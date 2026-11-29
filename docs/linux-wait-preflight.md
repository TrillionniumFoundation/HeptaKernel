# Native HIA numeric wait4 and waitid entry planning

The scalar exports `linux_wait4_preflight(pid:u32, options:u32)` and
`linux_waitid_preflight(which:u32, id:u32, options:u32)` receive the raw
32-bit x86-64 kernel arguments after ABI narrowing. They preserve Linux's
checks and precedence in `kernel_wait4` and `kernel_waitid_prepare`, using the
pinned `kernel/exit.c` and `include/uapi/linux/wait.h`.

A successful result packs exact effective options in bits 0–31 and an internal
route in bits 32–34: 0 any child, 1 explicit PID, 2 caller's current process
group, 3 explicit process group, 4 pidfd lookup pending. The caller retains the
original identifier. For wait4 an explicit process group is the positive
magnitude of the negative PID, after INT_MIN has been refused. wait4 supplies
implicit WEXITED. waitid requires an explicit event class and preserves
WNOWAIT. P_ALL ignores the identifier. An admitted pidfd still needs lookup
and may add WNOHANG for a nonblocking file.

Malformed flags or waitid selectors return the bit pattern of sign-extended
-EINVAL. wait4 with valid flags and INT_MIN returns sign-extended -ESRCH.
Those error words cannot collide with the success result.

```sh
python3 -I -S -B tests/test_linux_wait_preflight.py \
  --compiler /path/to/native-compiler --linux /path/to/pinned-linux \
  --report /tmp/linux-wait-preflight.json
```

Two local builds and runs give one identical report. A direct HIA ELF emission
with no undefined symbols is matched by exact loaded .text. The test derives
supported flags from the pinned Linux header, checks 71,984 calls and matches
15 raw Linux host errno observations. A compiled negative control that admits
WEXITED as a wait4 user flag is rejected.

This component does not resolve a process group, acquire pidfd state, inspect
a child, copy user data or implement either syscall. No Linux ABI row closes.
