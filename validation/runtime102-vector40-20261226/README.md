# Runtime102 original vector/ioctl40 campaign: actual execution

The unchanged runtime102 image passed all 40 original cases on `pc` and `q35`:
eight cases each for iovec, positional vectors, positional vectors v2,
FIONREAD and ioctl close-on-exec. The aggregate observed 1,312 syscalls and
1,312 completed returns, including 302 errno results and 28,060 native copied
bytes. Complete original-observer saved replay passed for all forty cases and
250 anonymous physical frames, with zero additional guest, compiler, native
host or Linux executions.

The authoritative `ai395` job `1a2b47a8d58-d253-35634` exited zero after
363.3868182929873 seconds. Its only launch used idempotency key
`hk-6bd13-runtime102-vector40-r1` and source commit
`34356998cb70fa642c8cd7e69915f76a5cb60c84`. Exact launch, complete small logs,
source identities and individual case counters are in `execution-evidence.json`.
Driver stderr was empty; the outer launcher emitted one newline.
`process-final-state.json` records the authoritative durable terminal state.

## Original retained evidence

The complete 33,288,948-byte aggregate remains on `ai395` at
`/tmp/heptakernel-6bd13af-20261226-runtime102-vector40-r1/report.json`, SHA-256
`a6c628a87a6933f00f32e9f1931b0e773dcd50d3cf04ac7b81e3fd6f10d2a10a`.
The original corpus retains 7,632 artifacts and 655 frozen source identities.
The compact 77,984-byte evidence was transferred byte-exactly, SHA-256
`e22472ec6fc7b04499bf3de8a7f50cef5dfe0167b0d8cd2786ed08dc85d4be22`.

A deterministic report-only gzip remains at
`/tmp/heptakernel-6bd13af-evidence-20261226/vector40-r1/report.json.gz`:
1,852,510 bytes, SHA-256
`1a4a0ca336bd74fd2659c92c4eee9e7f2ac14ee87d25112555ce95800d3e26e8`.
The gzip does not contain the separate raw case corpus.

The retained Linux close-on-exec reference at
`/home/qq/heptakernel-hia-native-20261225-baseline83-r1/reference/linux-owned-cloexec-reference/report.json`
was fully reverified with its original reader and complete retained artifacts.
Its 1,363,673 bytes have SHA-256
`60745fc83a0c44c46b6e8356d3f7397af97aa67b87ca3338cbeffbe28f39d472`.
The host, `pc` and `q35` reference observations each retain 222 cases and 246
calls. They are retained reference evidence; this campaign adds no Linux boot.

## Scope

`full_vector40_matrix_qualified` is true. The forty guest cases cover five
workflow targets, using their original stimuli and complete observation bodies;
this does not claim execution of the original standalone consumer mains.
The initial six-frame retention and frozen-open constraints remain explicit.
The 83-target inventory is a different count. Complete-runtime, default-profile,
general usercopy/ioctl/execve, supervisor recovery, scheduler/SMP and initial
six-frame release gates remain false; whole-Linux acceptance remains `HOLD`.
