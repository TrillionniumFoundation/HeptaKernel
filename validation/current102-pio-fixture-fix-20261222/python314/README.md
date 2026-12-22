# Python 3.14 PIO fixture comparison

Both the original and corrected source pass all 19 tests on the observed Python
3.14.4 [GCC 15.2.0]. This run does not reproduce the original GitHub CI
UnboundLocalError and does not infer its cause from interpreter versions.
The prior CI failure remains authoritative for that run.

The original 37954-byte source SHA-256 is
14c2ae2689368e210ca2efedcb0080fe75fadb701a205c1fa2d317bdceb1378b.
The corrected 37966-byte source SHA-256 is
b88eba0ced2101e5c7e597b6be67f2f7917945c974b51b09c33c5f380314d551.
Only the comprehension target and matching offset operand change from copy
to occurrence. No canonical repository file is modified by this comparison.

Each actual command is /usr/bin/python3 -I -S -B followed by the private
tests/test_disk_init_getcwd_owned_current_pio_runtime_support.py and -v.
Original and fixed commands, raw streams, source bytes, statuses and complete
runner source are retained. The actual Python executable resolves to
/usr/bin/python3.14, 7477160 bytes, SHA-256
52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41;
its before/after identities are equal.

The initial r1 children failed during import because the private copy lacked an
arch fixture; they did not execute 19 tests. Their FAIL records and original
streams remain unchanged. Missing tracked inputs were then copied into the
private tree, with all additions indexed in r2. In a fresh log directory r2
executed 19 original and 19 corrected tests, both exit 0. Its report says
BOTH_PASS_ON_OBSERVED_INTERPRETER and does not relabel earlier failures.

These are source/admission fixtures, including the suite's input-ELF and model
checks. New kernel-native HIA calls, full current-image validations and QEMU
guest executions are zero. No extra tests are run during packaging.

member-index.json binds every other member by byte size and SHA-256. It excludes
itself; the archive digest covers the index. The separate receipt records full
archive readback, with safe relative regular files and no duplicates.
