//! Verifying an archive: every segment, every pack, every chunk and every file of every
//! snapshot. Reports which files are affected by damage.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use archydes_format::consts::segment_type;
use archydes_format::reader::WalkItem;
use archydes_format::{EntryKind, Error, ReadAt, Result};

use crate::reader::Reader;

/// What [`verify_staged`] is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Every pack is decoded and every chunk compared with its ID.
    Packs,
    /// Every file of every snapshot is rebuilt and compared with its hash.
    Files,
}

#[derive(Debug, Clone)]
pub struct DamagedFile {
    pub snapshot: u64,
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default, Clone)]
pub struct VerifyReport {
    pub segments: usize,
    pub packs: usize,
    pub chunks: usize,
    pub files: u64,
    pub bytes: u64,
    /// Problems with the structure (segments, footers, index).
    pub problems: Vec<String>,
    pub damaged_packs: Vec<u32>,
    pub damaged_files: Vec<DamagedFile>,
    /// Remains of an interrupted append after the last footer (not part of the archive).
    pub interrupted: u64,
}

impl VerifyReport {
    pub fn is_ok(&self) -> bool {
        self.problems.is_empty() && self.damaged_packs.is_empty() && self.damaged_files.is_empty()
    }
}

/// Checks what can be checked without the password of an encrypted archive (or without
/// opening it at all): every segment against its payload hash, unknown critical segments and
/// damaged areas. Recovery data is checked separately (`archydes_recovery::check`).
pub fn verify_structure<R: ReadAt + ?Sized>(src: &R) -> Result<VerifyReport> {
    let mut report = VerifyReport::default();
    let mut hb = [0u8; archydes_format::consts::HEADER_LEN];
    src.read_exact_at(&mut hb, 0)?;
    archydes_format::Header::decode(&hb)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut footers = 0;
    for item in archydes_format::walk(src) {
        match item {
            WalkItem::Segment { offset, header } => {
                report.segments += 1;
                if !segment_type::is_known(header.kind) && header.kind < 0x8000 && header.is_critical() {
                    report.problems.push(format!("unknown critical segment type {:#06x} at {offset}", header.kind));
                }
                let mut hasher = blake3::Hasher::new();
                let mut pos = offset + archydes_format::consts::SEGMENT_HEADER_LEN as u64;
                let mut left = header.payload_len;
                while left > 0 {
                    let n = left.min(buf.len() as u64) as usize;
                    src.read_exact_at(&mut buf[..n], pos)?;
                    hasher.update(&buf[..n]);
                    pos += n as u64;
                    left -= n as u64;
                }
                if hasher.finalize().as_bytes()[..16] != header.payload_hash {
                    report
                        .problems
                        .push(format!("{} segment at {offset}: hash mismatch", segment_type::name(header.kind)));
                }
            }
            WalkItem::Footer { .. } => footers += 1,
            WalkItem::Damaged { offset } => report.problems.push(format!("damaged area at offset {offset}")),
        }
    }
    if footers == 0 {
        report.problems.push("no readable footer".into());
    }
    Ok(report)
}

/// `progress(done, total)` in bytes of uncompressed data; returning `false` cancels.
pub fn verify<R: ReadAt>(reader: &Reader<R>, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<VerifyReport> {
    verify_staged(reader, &mut |_, done, total| progress(done, total))
}

/// Like [`verify`], and says which stage `progress(stage, done, total)` belongs to. `done` counts
/// over all stages; within large files it advances as they are read, not only at their end.
pub fn verify_staged<R: ReadAt>(
    reader: &Reader<R>,
    progress: &mut dyn FnMut(Stage, u64, u64) -> bool,
) -> Result<VerifyReport> {
    let archive = &reader.archive;
    let index = &archive.index;
    let mut report = VerifyReport {
        packs: index.packs.len(),
        chunks: index.chunks.len(),
        interrupted: archive.interrupted,
        ..Default::default()
    };
    report.problems.extend(archive.warnings.iter().cloned());

    // 1. Structure.
    for item in archive.walk() {
        match item {
            WalkItem::Segment { offset, header } => {
                report.segments += 1;
                let known = segment_type::is_known(header.kind) || header.kind >= 0x8000;
                if !known && header.is_critical() {
                    report.problems.push(format!("unknown critical segment type {:#06x} at {offset}", header.kind));
                }
            }
            WalkItem::Footer { .. } => {}
            WalkItem::Damaged { offset } => report.problems.push(format!("damaged area at offset {offset}")),
        }
        if let WalkItem::Segment { offset, header } = item
            && archive.is_encrypted()
            && header.kind == segment_type::PLAIN_TOC
        {
            report.problems.push(format!("PLAIN_TOC at {offset} in an encrypted archive"));
        }
    }
    if let Some(encryption) = archive.encryption() {
        let off = archive.footer.key_info_offset;
        match archive.read_segment(off, segment_type::KEY_INFO, archive.footer_offset) {
            Ok((_, payload)) if payload == encryption.key_info => {}
            Ok(_) => report.problems.push(format!("KEY_INFO at {off} differs from the one in use")),
            Err(e) => report.problems.push(format!("KEY_INFO of this generation: {e}")),
        }
    }
    for (name, off, kind) in [
        ("INDEX", archive.footer.index_offset, segment_type::INDEX),
        ("INDEX_COPY", archive.footer.index_copy_offset, segment_type::INDEX_COPY),
    ] {
        if off != 0
            && let Err(e) = archive.read_segment(off, kind, archive.footer_offset)
        {
            report.problems.push(format!("{name}: {e}"));
        }
    }

    // 2. Packs and chunks, in parallel.
    let mut chunks_by_pack: Vec<Vec<u32>> = vec![Vec::new(); index.packs.len()];
    for c in 0..index.chunks.len() as u32 {
        chunks_by_pack[index.chunks.pack[c as usize] as usize].push(c);
    }
    let pack_total: u64 = index.packs.iter().map(|p| p.ulen).sum();
    let file_total: u64 = index.snapshots.iter().flat_map(|s| &s.entries).map(|e| e.size).sum();
    let total = pack_total + file_total;

    let bad_chunks = Mutex::new(HashSet::new());
    let bad_packs = Mutex::new(Vec::new());
    let next = AtomicUsize::new(0);
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let (tx, rx) = mpsc::channel::<u64>();
    std::thread::scope(|s| {
        for _ in 0..threads {
            let tx = tx.clone();
            let (next, bad_chunks, bad_packs, chunks_by_pack, cancelled) =
                (&next, &bad_chunks, &bad_packs, &chunks_by_pack, &cancelled);
            s.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= chunks_by_pack.len() || cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    match reader.decode_pack(i as u32) {
                        Ok(data) => {
                            for &c in &chunks_by_pack[i] {
                                let ch = index.chunks.get(c);
                                let slice = &data[ch.off as usize..(ch.off + ch.len) as usize];
                                if archive.chunk_id(slice) != ch.id {
                                    bad_chunks.lock().unwrap().insert(c);
                                }
                            }
                        }
                        Err(e) => bad_packs.lock().unwrap().push((i as u32, e.to_string())),
                    }
                    let _ = tx.send(index.packs[i].ulen);
                }
            });
        }
        drop(tx);
        let mut done = 0;
        for n in rx {
            done += n;
            if !progress(Stage::Packs, done, total) {
                cancelled.store(true, Ordering::Relaxed);
            }
        }
    });
    if cancelled.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    let mut bad_packs = bad_packs.into_inner().unwrap();
    bad_packs.sort();
    for (i, e) in &bad_packs {
        report.problems.push(format!("pack {i}: {e}"));
    }
    let bad_pack_set: HashSet<u32> = bad_packs.iter().map(|(i, _)| *i).collect();
    report.damaged_packs = bad_packs.into_iter().map(|(i, _)| i).collect();
    let bad_chunks = bad_chunks.into_inner().unwrap();
    if !bad_chunks.is_empty() {
        report.problems.push(format!("{} chunks do not match their IDs", bad_chunks.len()));
    }

    // 3. Files of every snapshot, several at once (rebuilding a file can take much longer than
    //    decoding its packs), in pack order so the workers share the decoded packs. A file that
    //    appears unchanged in several snapshots (same hash, same recipe) is rebuilt once; the
    //    result holds for every snapshot, since it is the same data read the same way.
    struct Job<'a> {
        seq: usize,
        snapshot: u64,
        entry: &'a archydes_format::Entry,
    }
    let mut results: Vec<(usize, u64, &archydes_format::Entry, std::result::Result<(), String>)> = Vec::new();
    let mut jobs: Vec<Job> = Vec::new();
    // Files equal to one rebuilt for an earlier job: (seq, snapshot, entry, seq of that job).
    let mut copies: Vec<(usize, u64, &archydes_format::Entry, usize)> = Vec::new();
    let mut first_of: HashMap<([u8; 32], u64), Vec<usize>> = HashMap::new();
    let mut skipped = 0u64;
    for snap in &index.snapshots {
        let files: HashSet<&[u8]> =
            snap.entries.iter().filter(|e| e.kind == EntryKind::File).map(|e| e.path.as_slice()).collect();
        let mut entries: Vec<_> = snap.entries.iter().collect();
        entries.sort_by_key(|e| reader.first_location(e));
        for e in entries {
            let seq = results.len() + jobs.len() + copies.len();
            let damage = reader.chunks_of(e).find_map(|c| {
                let pack = index.chunks.pack[c as usize];
                if bad_pack_set.contains(&pack) {
                    Some(format!("data in damaged pack {pack}"))
                } else if bad_chunks.contains(&c) {
                    Some(format!("damaged chunk {c}"))
                } else {
                    None
                }
            });
            let result = match (damage, e.kind) {
                (Some(reason), _) => Err(reason),
                (None, EntryKind::File) => {
                    let same = e.hash.and_then(|hash| {
                        let candidates = first_of.entry((hash, e.size)).or_default();
                        let found =
                            candidates.iter().map(|&j| &jobs[j]).find(|j| j.entry.recipe == e.recipe).map(|j| j.seq);
                        if found.is_none() {
                            candidates.push(jobs.len());
                        }
                        found
                    });
                    match same {
                        Some(original) => {
                            skipped += e.size;
                            copies.push((seq, snap.id, e, original));
                        }
                        None => jobs.push(Job { seq, snapshot: snap.id, entry: e }),
                    }
                    continue;
                }
                (None, EntryKind::Hardlink) if !files.contains(e.target.as_deref().unwrap_or_default()) => {
                    Err("hardlink to a missing original".to_string())
                }
                _ => Ok(()),
            };
            skipped += e.size;
            results.push((seq, snap.id, e, result));
        }
    }
    jobs.sort_by_key(|j| reader.first_location(j.entry));
    reader.plan_reads(jobs.iter().flat_map(|j| reader.data_chunks_of(j.entry)));

    let done = AtomicU64::new(pack_total + skipped);
    let next = AtomicUsize::new(0);
    let running = AtomicUsize::new(0);
    let rebuilt = Mutex::new(Vec::with_capacity(jobs.len()));
    // Every worker needs about two packs at a time; more workers than the cache holds would
    // decode packs twice.
    let workers = threads.min(reader.cache_slots() / 2).max(1).min(jobs.len().max(1));
    std::thread::scope(|s| {
        for _ in 0..workers {
            running.fetch_add(1, Ordering::Relaxed);
            let (jobs, next, done, cancelled, rebuilt, running) = (&jobs, &next, &done, &cancelled, &rebuilt, &running);
            s.spawn(move || {
                let mut mine = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= jobs.len() || cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    let job = &jobs[i];
                    let mut out = Counting { done, cancelled, written: 0 };
                    let result = reader.write_file(job.entry, &mut out).map_err(|err| err.to_string());
                    // The rest of a file that stopped early still counts as checked.
                    done.fetch_add(job.entry.size.saturating_sub(out.written), Ordering::Relaxed);
                    mine.push((job.seq, job.snapshot, job.entry, result));
                }
                rebuilt.lock().unwrap_or_else(|e| e.into_inner()).append(&mut mine);
                running.fetch_sub(1, Ordering::Relaxed);
            });
        }
        while running.load(Ordering::Relaxed) > 0 {
            if !progress(Stage::Files, done.load(Ordering::Relaxed).min(total), total) {
                cancelled.store(true, Ordering::Relaxed);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    reader.end_plan();
    if cancelled.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    results.append(&mut rebuilt.into_inner().unwrap_or_else(|e| e.into_inner()));
    let by_seq: HashMap<usize, std::result::Result<(), String>> =
        results.iter().map(|(seq, _, _, result)| (*seq, result.clone())).collect();
    for (seq, snapshot, e, original) in copies {
        let result = by_seq.get(&original).cloned().unwrap_or_else(|| Err("not checked".to_string()));
        results.push((seq, snapshot, e, result));
    }
    // Same order as reading them one by one: by snapshot, then pack order.
    results.sort_by_key(|r| r.0);
    for (_, snapshot, e, result) in results {
        match result {
            Ok(()) if e.kind == EntryKind::File => {
                report.files += 1;
                report.bytes += e.size;
            }
            Ok(()) => {}
            Err(reason) => report.damaged_files.push(DamagedFile { snapshot, path: e.path_nfc.clone(), reason }),
        }
    }
    progress(Stage::Files, total, total);
    Ok(report)
}

/// Counts what a worker rebuilds into the shared progress, and stops it when cancelled.
struct Counting<'a> {
    done: &'a AtomicU64,
    cancelled: &'a AtomicBool,
    written: u64,
}

impl Write for Counting<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::other("cancelled"));
        }
        self.written += buf.len() as u64;
        self.done.fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
