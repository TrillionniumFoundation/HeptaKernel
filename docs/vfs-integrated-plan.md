# Native VFS integrated numeric and dispatch preflight (experimental HOLD)

Integrates the numeric prefix of Linux 7.3.4 rw_verify_area with vfs_read
and vfs_write dispatch planning in one actual native HIA export. Parent
#283 exact a9feb5d27ed470095a99efdfbc4b2073162e1414 is retained byte for byte;
the four independent #282 files at bfcf371c8210d9a10734a1aa9eecfa7d9423c41a
are imported unchanged. No production locks or original acceptance gates
change. The new scalar range helper adapts the #282 range decision blocks
without their wire output. It replaces the caller-supplied numeric verification
result in #283, not live permission or file-operation effects.

Request: twelve little-endian u64 words in order: direction, mode bit,
CAN bit, supplied access_ok decision, original count, signed position bits,
position-present boolean, unsigned-offset policy boolean, direct operation
present, iterator operation present, supplied security errno, supplied
notification errno. Boolean fields must be 0 or 1; errno fields must be
0 or -1..-4095 in two's complement. Reply: five little-endian u64 words
(status, errno, pending count, reached-stage mask, pending route).
Status 1: reply shorter than 40 bytes, no writes. Status 2: malformed
request, remaining reply words zero. Status 0 means valid wire, not success
of an actual I/O. Stage bits 1/2/4/8/16 denote logical access, numeric
verification, write bracket, security, and notification checks, respectively.
Routes 0/1/2 denote no operation/direct/iterator. The numeric check sees
the original count before clamping; security refusal precedes notification;
both precede selecting a route. All request words are decoded once, and the
validated scalar values are propagated rather than reread. This is not a
coherent snapshot of a concurrently writable request; stable nonaliasing
buffers remain a caller obligation.

Independent oracle extracts all four actual functions (unsigned_offsets,
rw_verify_area, vfs_read, vfs_write) from the pinned Linux file
fs/read_write.c at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d,
Git blob ccaaa454dce0240a38c1cb0fa88896dd347b541f, SHA256
3b0f4859b379dce907d3836354bbc1d1fd8af98b84189630125126021f343f23.
The C shims observe ordered access, actual numeric verification, security
and fsnotify permission inputs with original position/count/mask, direct
preference and write bracket/counter ordering. They are synthetic inputs,
not live effects. Callbacks return zero, so positive transfer accounting,
actual user access validation, locking, LSM, fsnotify and I/O are open.

Two separate final local runs and a third strengthened oracle run give
identical reports: 69,136 differential cases, exact 31 branch categories,
11 explicit directed expectations, 111 malformed requests, 40 short replies,
13 separately compiled semantic mutation controls, each detected. The
original input/output/unused buffer guards and loaded .text equality remain.
The initial duplicate SSA names caused native compiler exit 2; preserved
locally as rejected-r1.hepta. The first passing revision reread validated
words; final revision removes those rereads. No claim of concurrent safety.

Source/object/text SHA256:
e414908c8e9212cc1acb59eeb69b6ada0fe66b68190de0820d9ea4d824b5cea9 /
684e30e468dff96e237c5f5b05e30fc10d66c572134b8559689fa5dbd7bb2af3 /
fe7a5468f6fcdf5c48619ba6a1b18ca844c91695ff1dcb5f2ac93f216eac0219.
Experimental Hepta #965 exact 5a1658e9ac1d8318eff4f0703c40f1ea13350685,
compiler b78a0a4475f71c027d86e2221737e052ad5dba6711eac3a4ddf6e9faeba775bd.
Independent CI is required. All 17 HOLD gates, 422 syscall obligations,
historical failures, original 3s/5s/60s budgets and post-IRET stale remain.
No full Linux syscall or gate credit.
