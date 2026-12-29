# Ordinary numeric NOT/blend rolling arithmetic — strict PASS, cost negative

A single mutually exclusive alternate to the earlier strictly qualified
anonymous copied numerical word-vector function. No actual bitmap,
permissions, resources or state. The original full-word complement
is unchanged; the blend is the pure identity
`(a & (~m & top)) | (b & m) = a ^ ((a ^ b) & m)` for a,b,m within
the original width. Each bit selects the same anonymous numeric value.
Input construction, shape checks, limits, and per-word read/store
orders are unchanged. For each byte, the read shift advances by 8
rather than multiplying the index by 8, and serialization emits the
current low byte then right-shifts the current word by 8; all original
load/store operations and their order remain. No checks are elided.
Full final-word padding values are still written, not masked away.

The **unchanged strict decoder was applied before any native entry
call**, on all old strictly qualified and new cold objects (including
subsequent mutants). The new two cold images have exact matching
object bytes and raw SP3376/formula14248, the previous strict candidate
SP3360/formula14200. The original unqualified old graph was never
executed. All 3,572 original defined anonymous corpus rows (1,811
ILP32; 1,761 LP64), two cold new native views and old qualified view,
six true original C O0/O2/UBSan profiles, and original output digests
match. The independent blend identity is checked over the supplied
full numeric inputs. Original no-write invalid and null-empty controls,
three separately strict-checked compiled semantic mutants, and two
actual 16KiB user-stack guards, 4KiB live caller reserve, 58 calls and
two stack/two input/one input-write faults each, pass.

Same-caller host cost uses every LP64 row (1,761), with real original
C LP64 vs old qualified vs new. True i386 C semantic replay is separate:
comparing QEMU i386 timing to native x86-64 HIA would not be like-for-like.
The original C baseline assumes legal domain while HIA keeps preflight;
every timed call checks the result and output guards. 16 fresh
ABBA/BAAB processes, 112,704 checked actual calls. Hot paired medians
ns/call: old HIA 12,898.56 vs new 14,597.93 (about 13.2% slower);
original C 48.46 vs new 15,955.77 (about 329x slower). No cost
improvement claim or promotion, despite semantic and strict-stack pass.

No actual system or policy, permissions, resource selection, hardware,
network or files are involved.
