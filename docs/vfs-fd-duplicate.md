# Generation-bound native duplication to a known empty slot (HOLD)

Parent: 868c4f008810a874ad8af2ebe9288cceb612f922 (#349).
A new HIA subject accepts four little-endian u64 words (source descriptor,
source generation, destination descriptor, destination generation).
It requires two distinct valid slots, valid slot shapes, a live source,
matching generations and an empty destination. The destination alone
receives the source object and access mode, with its own generation
incremented once. Reject stale/closed/range/same descriptor with EBADF,
busy destination with EBUSY, exhausted destination generation with
EOVERFLOW, invalid shape with status 2, short reply with status 1 and
no writes. The source and all other table bytes stay unchanged.

The caller supplies a trusted stable object binding, exclusive serialized
access and disjoint buffer extents. The three writes are not atomic.
This is an exact-target duplication primitive, not the Linux descriptor
allocation/dup2/dup3 semantics, open-file-description reference counting,
or a guest syscall. It cannot reclaim a backing object on close.

Two byte-identical desktop native campaigns each passed 19,378 wire calls
and 384 actual Linux dup cycles; 768 closes, 256 reads, 256 writes,
256 access-mode refusals and 768 stale descriptor refusals. The duplicate
survives closing the original; native backing bytes, independent Linux
file content, size, cursor and all guards were checked. Six separately
compiled mutants detected: stale source, stale destination, generation,
mode, exhausted destination, busy destination. Compiler SHA256 stays
87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
New object 41714c8a20e6d6d81227f40318c6126deb5c3a8670d6a095de5fb4092bfe7236;
source 541bf69fee8964560438cc6b34584d0694d0f8b57cccf52e943d76a667e1894f;
text b549d1e5f41abb76b7ef8b9e47508e88486113c01497a02753fede43e0a29475;
report 0fc76465e94f1a2c7ae172b491ef50b96d738584b56609f8415c82f3a93f260e.
The inherited three native objects remain byte identical. Hosted independent
qualification remains necessary. All original Linux acceptance gates and
syscall obligations remain HOLD.
