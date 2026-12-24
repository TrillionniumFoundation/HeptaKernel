# Isolated native Linux pipe syscall frame adapter

This opt-in fixture links the exact prior native poll, FIFO owner and descriptor
alias implementations to the existing HIA x86 raw SYSCALL capture. It does not
replace any default VFS or production dispatcher. The fixed private single pipe
uses 8 descriptors, a 4-page ring, an 8192-byte stable user window, and a
59112-byte exclusive context. Only O_NONBLOCK pipe2, full 4096-byte read/write,
dup/dup2/close and one nonblocking poll record are accepted. Unsupported lengths
and modes are explicit refusals; no wait queues, epoll, signal delivery,
blocking IO, arbitrary VMAs, concurrent mutation, general partial Linux copy
semantics, or production Linux boot qualification are claimed. EPIPE is the
return code only. Stable disjoint owned memory is a precondition, not general
page fault recovery.

Whole-range validation rejects crossings before staged state or bytes are
published: pipe2 (4 bytes in window), read/write (1 byte in-window) are tested
in addition to entirely invalid requests. This is the fixture's all-or-nothing
policy, not a claim about Linux partial copy. Host Linux 6.18.64 independently
compares 33 equivalence cases; five private policy cases are excluded explicitly.
Original Linux 7.3.4 sources are independently bound; prior poll/owner/alias C
comparisons remain.

Actual x86 CPL3 user code issues 38 raw SYSCALL instructions per QEMU pc and
q35. The existing compiler-native raw terminal captures all registers and
returns through its own terminal path; test transport only moves arguments,
sets the return word, and emits before/after bytes. Linked native text matches
each source object except seven verified PLT32 call operands. Each board emits
5,127,568 bytes, identical to the other board, including full raw frame,
context and user window before and after every call. Matched terminal user UD2
and actual guards are required. A separately compiled omitted-read-copy mutant
reaches the 17th syscall and actual CPL3 data check rejects it. Host native
all-state equality covers 38/38 calls.

The original disk-init-boot stack ABI reserves 262144 bytes for syscalls.
The fixture uses exactly that separate extent; the native body depth is 24664
plus 184 overhead (raw frame160, callback call8, callback save8, gateway call8).
The unchanged 3x+4096 policy requires 78640 bytes; this does **not** pass or
replace the 65536 standalone component guard: alias STEP 63424, owner STEP
42640, poll 13120 still meet their original bound. INIT requires 16480.
Qualified QEMU10.0.13, all 169 runtime files and compiler hashes are rechecked.

Reproduce with `make -f tools/linux_pipe_guest_v1.mk test-native-linux-pipe-guest`
and explicit PIPE_GUEST_DISJOINT, PIPE_GUEST_KERNEL, PIPE_GUEST_CAPTURE,
PIPE_GUEST_QEMU, PIPE_GUEST_QEMU_BINARY pointing to qualified tool files. Output
must be a new directory. Synthetic byte records independently replay via
`make -f tools/linux_pipe_guest_v1.mk replay-native-linux-pipe-guest`.
No hosted result claimed.

## ABI and protected roots

The actual native object's five metadata records are compared exactly against
the public ABI contract. Shape and frame guard failure controls use genuine
read-only memory and PROT_NONE end guards, checking whole mappings. A valid
pipe2 also writes the last eight allowed bytes immediately before PROT_NONE.
The dedicated hosted workflow restores the old, source-bound ordinary compiler,
rebuilds the two pinned raw-entry compiler profiles, and extracts the same
original QEMU restoration verifier; hosted execution remains separate from the
real local Make entry and saved byte replay.

## Canonical owner admission

Before any gateway-only result (including unknown syscall, bad descriptor or
negative poll descriptor), the native adapter invokes the unchanged original
alias-poll guard with fd 8. The original function returns EBADF for this
sentinel only after its complete canonical alias/owner/refcount validator
passes. The adapter clears its own temporary request/reply and maps failed
internal admission to EINVAL, leaving original canonical bytes and user
window unchanged. This is an internal fixture corruption gate; ordinary
valid-state unknown syscalls still return ENOSYS. The former binary's wrong
ENOSYS on corrupted magic is reproduced by a separately compiled bypass.
97 malformed empty/active canonical cases, the previous 45 guarded refusal
cases and original positive/negative syscall corpus pass. New native frame
body 24728 plus 184 transport overhead requires 78832 of unchanged separate
262144 bytes; all original standalone 65536 byte guards remain. Both actual
guest byte streams and observers match the preceding committed records exactly.
