# Changelog

## Unreleased

- `verify` reads through a read plan: packs are decoded once and kept only while files still
  need them, and files are rebuilt and checked in parallel. Several times faster on archives
  with many shared blocks.
- `verify` rebuilds a file that is identical in several snapshots (same hash, size and blocks)
  only once and reports the result for every snapshot.
- `extract` uses the same read plan.
- `verify_staged` reports progress per stage (packs, files); `verify` stays as it was.

## archydes 1.0.0 · specification 1.1 – 2026

First public release.

- Specification 1.1: format 1.0 (deduplication, reverse transformations, recovery data,
  snapshots) and 1.1 (encryption with XChaCha20-Poly1305 and Argon2id).
- Reference decoder in Rust and the `archydes` tool: `info`, `list`, `extract`, `verify`, `repair`.
- Test vectors with a checker (`testvectors/check.py`).
