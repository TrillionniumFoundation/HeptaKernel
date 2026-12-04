# Bounded anonymous page protection: implementation in progress

The native permission-owner component is implemented and independently checked.
The actual guest `mprotect` integration, complete boundary campaign and source
mutation controls are still being implemented. This checkpoint is not hardware
mprotect closure. Full Linux acceptance remains HOLD.

The 1600-byte owner retains the original 544-byte anonymous physical ledger.
A 1056-byte permission sidecar carries magic `HKMP0001`, version 1, the same
nonzero generation, 64 rows, and one physical-address/protection pair per slot.
Every sidecar physical address must match its owner slot; holes have protection
zero, while allocated frames allow PROT_NONE, PROT_READ and PROT_READ|PROT_WRITE.
PROT_NONE retains the frame and its allocation ownership. Permissions alone
cannot make that slot available for reuse.

The new `guest_anon_protect.hepta` entry point admits Linux-numbered mprotect,
synchronizes sidecar state after the original native map/unmap transition on a
private stage, and commits a generation-bound permission transition. Protection
changes leave all physical addresses unchanged and advance both generations.
Every validation completes before any state write. Protection refusal and
same-permission admission leave all owner bytes unchanged. Other protection
masks return explicit EOPNOTSUPP for nonempty ranges.

Fresh initial validation compares 1749 native calls with an independent state
model and binds complete invoked library text to two identical empty-PATH
compilations. See
[the native owner checkpoint](../validation/guest-mprotect-owner-checkpoint-20261204.json).
This is an early checkpoint; additional source/model hashes and hardware
receipts will accompany the completed integration.

Actual raw Linux probing has established an intentional difference to retain in
the final oracle: with a hole in the middle of a three-page range, Linux can
change prefix permissions and then return ENOMEM, leaving suffix permissions
unchanged. This bounded owner preflights the entire range and refuses a hole
without changing any page. Aligned zero length succeeds; unaligned addresses
return EINVAL; a one-byte length protects its full containing page. The existing
anonymous-mapping implementation and complete regression suite remain intact.
