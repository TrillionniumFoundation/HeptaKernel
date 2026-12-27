# Runtime102 ioctl/cloexec caller: completed native execution

The unchanged original `test-disk-init-ioctl-cloexec-caller` main completed
against the exact fault-controls runtime102 objects. Its 522 cases made 734
actual native caller invocations: 668 real owner entries, 26 controlled-import
calls and 40 shape/frame/stopped refusals. The original live observer checked
guarded roots and reported 430 successful cloexec calls, 116 EBADF returns,
100 ENOTTY returns and ten internal EIO returns.

The original main used two C compiler and two linker commands. It added zero
HIA compiler executions, guest boots or Linux-reference executions. The retained
Linux host/PC/Q35 reference contributes 738 previously recorded observations,
with its complete report identity recorded in the receipt.

## Saved readback scope

A separate process verified all 522 cases, all 734 ordered calls and 860 complete
decompressed root blobs, totaling 64,700,128 bytes, together with source,
library and full-candidate bindings. The original observer does not provide
`verify_saved`; the adapter's scope is **artifact/full-case-catalog/full-blob
readback**. Saved guard bytes are absent, so this replay does not repeat the
original live guard comparison or add a complete independent semantic oracle.
The receipt preserves this distinction explicitly.

## Exact identity and retained evidence

- Source commit: `d40408ff3ce24dfd5bb1fce926ef11acd352403d`.
- Runtime image: 2,519,212 bytes, SHA-256
  `11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
- Original outer report: 1,829,781 bytes, SHA-256
  `170f2917a579d25e172a6b11cd04bd932e2532d5cf54102a1268dbb920239236`.
- Producer job: `1a2b54dee0e-d253-3826f`; independent replay:
  `1a2b55cf7ab-d253-385fb`.
- Complete raw corpus on `ai395`:
  `/home/qq/hkdc873/cloexec-caller-r1`.
- Producer and replay logs:
  `/home/qq/hkdc873/logs/cloexec-caller-r1` and
  `/home/qq/hkdc873/logs/cloexec-caller-replay-r1`.

[execution-evidence.json](execution-evidence.json) retains original process
states, exact commands, stdout, stderr, file identities, compact observations
and both readback summaries. It records 647 source inputs and 1,892 artifacts;
complete inventories remain in the original outer report. This compact receipt
does not replace the full raw corpus.

Replay with the frozen source checkout:

```sh
python3 -I -S -B /home/qq/hkdc873-native15-source-r1/tests/test_host_disk_init_fault_controls_cloexec.py --verify-report /home/qq/hkdc873/cloexec-caller-r1/report.json
```

This closes the bounded native caller target on this candidate. Whole-runtime
qualification, default profile promotion and full Linux acceptance remain
pending.
