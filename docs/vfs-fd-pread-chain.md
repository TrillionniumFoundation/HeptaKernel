# Native FD route to positional RAM read (host fixture, HOLD)

The host fixture uses two independently compiled HIA programs with the
locked compiler: the bounded descriptor router and the existing RAM-file
data operation (pread opcode 7). A small trusted Python adapter binds an
admitted opaque object ID to stable backing and a separate data-state
generation. Descriptor generations never stand in for data generations.
Denied routes and missing object bindings return without calling the data
entry. No production HIA source is changed.

Two independent Dot-host runs compare 1,000 native reads byte for byte
with Linux pread on separately opened temporary files, including EOF,
zero count, short copies, and out-of-file offsets within the declared
fixture range. They also check 3,000 denials (write-only Linux FD, stale
cookie, closed slot, missing object, out-of-bounds FD and unsigned maximum
FD), all with zero data calls. All native object states and Linux
descriptor cursors stay unchanged; report copies match byte for byte.
The first local trial with larger offsets was revised after Linux rejected
a near-INT64_MAX position; this fixture does not claim Linux wide-offset
admission parity.

Sequential host composition is not guest syscall dispatch, kernel FD
lifetime/ownership, real credential checks, or concurrent mutation safety.
Full Linux acceptance remains HOLD.
