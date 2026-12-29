# Default101 close_range / missing execve route evidence

This is a fresh actual default101 campaign. It is independent of the separately
composed default102 image. No result is borrowed from a later image.

- Eight PC/Q35 boots, 328 complete returns.
- 56 close_range calls: 40 successes and 16 EINVAL returns.
- 16 actual execve ENOSYS returns, zero successful default execs.
- Full original runtime verification, saved-memory replay, and three rejected
  report/return tampering controls.
- Capsule: 1973 regular files, 169479842 uncompressed
  bytes. Every member's complete size and SHA-256 was checked after compression.

The capsule contains both complete run directories under campaign/ and
saved-replay/. manifest.json lists every member. report.json and saved-replay.json
are unchanged copies of their original receipts.

Source documentation is docs/disk-init-production-close-range-v1.md.
The exact guest image is 1df60c9e7f38b8da53ee6a2c58f74d10a603a23f62285adad1df42d042186b2a.

External runtime101 build artifacts and qualified compiler/tool dependencies
remain at their original recorded paths. They are not included in this capsule.
The saved reader intentionally retains those path/identity checks; the capsule
is not claimed to be independently relocatable or a self-contained toolchain.

This records adoption of bounded default close_range semantics and the
remaining default execve gap. default_execve_adopted=false and Linux acceptance
remains HOLD.
