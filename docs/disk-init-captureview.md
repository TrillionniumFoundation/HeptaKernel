# Resident callback views

Select `--with-captureview --with-boottail --with-faultgate` when
[rebuilding the compilers](disk-init-faultgate.md). Run the host test
against the newly built profile.

```sh
python3 -I -S -B tests/test_disk_init_capture_view.py \
    --captureview-compiler "$OUTPUT/captureview/compiler-rebuilt-2"
```

In the [direct trap build](disk-init-trap-direct.md) replace
`--frametail-compiler` with
`--captureview-compiler "$OUTPUT/captureview/compiler-rebuilt-2"`.
Use the same ordinary and distinct-register guest campaigns, replay
and negative tests. Omission preserves the previous profiles.

Contract 34 accepts the live capture pointer in RDI. RBP after its
save supplies the actual observed stack address. The HIA declaration
binds the frame length and both resident views to five checked operands.
The generated export materializes them directly. There is no caller
LEA and no RSI table read. The immutable view table remains linked
and checked because the preceding boot-tail ABI locates the stop words
at `bootflow_words + 168`. One assembly jump still connects capture to
the compiler-generated callback.

On a normal return the wrapper gives the recovery pointer to capture,
using its inherited return word. Exit remains a native halt. On refusal,
the wrapper releases its private frame, aligns the stack and pushes
four checked view words below the original return address. The stack
analyzer permits these four exact immediate pushes at their individual
instruction sites and accounts for 40 bytes before the non-returning
jump, including alignment. No additional return word is pushed.

The guest checks live callback arguments and the inherited return
address on exit. A getpid followed by exit also exercises the resume
branch. Refusal remains covered by the static stack and byte checks.
