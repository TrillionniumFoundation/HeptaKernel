# Anonymous pipe vectors

This profile extends the [pipe pair](disk-init-pipe-pair.md)
with `readv` and `writev`. The
[HIA provider](../src/disk_init_pipe_vectors.inc.hepta)
uses the same descriptors, circular queue, shared flags and endpoint
lifetime as scalar I/O. It checks the vector count, imports each
16-byte descriptor and determines the request length before deciding
whether to transfer. Zero-length entries consume no queue bytes.

A read takes the available prefix and may stop inside a segment.
The implementation checks every user span it needs before copying
any bytes or advancing either ring index. Writes through one page
remain atomic even when the request wraps across the end of the FIFO.
A read that would overwrite an unread descriptor still needed for
this transfer returns `EOPNOTSUPP`. Overlapping output spans and
writes into already consumed descriptors are supported. The
single-page user mapping, pipe capacity, nonblocking behavior and
scheduler limitations of the prior profile still apply.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_pipe_vectors.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/pipe_vectors
python3 -I -S -B tests/check_disk_init_event_stack.py build/pipe_vectors/guest.elf
~~~

The [campaign](../tests/test_disk_init_pipe_vectors.py)
compares 8,588 hosted frames and 168 Linux operations using real
pipes. PC and Q35 each execute 14 returns and compare all user bytes
twice. Cases include short reads, an invalid final segment, overlap,
wrong-end access, EOF, metadata boundaries and descriptor aliasing.
Full Linux acceptance remains on hold.
