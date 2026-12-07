# x86 actual headers_install checkpoint

Two isolated actual upstream `make ARCH=x86 headers_install` executions passed.
The independent replay has exactly the same 1,025 installed paths, bytes and
file modes: 7,411,119 installed bytes, 1,007 tracked source header inputs, and
18 generated inputs (14 asm-generic wrappers, three syscall headers and one
version header). Every installed header is bound to its original saved
headers_install.sh command and immutable or generated input.

The 10 adversarial host tests passed. Complete primary/replay commands and
output are retained with the original build/install trees, generated input
bytes, saved commands, complete pinned source-input snapshot and tool/test
sources in original-evidence.tar.xz. Report and original-evidence.json bind
their hashes. No kernel was built or executed.

This qualifies actual source exports for the recorded x86 make invocation.
It does not resolve structure layouts, ioctl/compat ABI semantics, all build
configurations or Linux implementation coverage. Other architecture labels
remain explicitly NOT_RUN_YET in the matrix at this checkpoint. Both global
completion flags remain false.
