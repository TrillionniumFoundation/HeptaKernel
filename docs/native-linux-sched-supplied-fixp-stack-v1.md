# Ordinary fixed-point mathematical supplied value guard

This separate host test preserves both previous candidate sources and their original public C comparison receipts. It executes only anonymous scalar degree/period arithmetic and explicit caller-owned short data views. No actual sensor, signal, device, navigation, control or kernel state is present. Prior mathematical validity and final narrowing policies are unchanged.

The pinned compiler rebuilds two identical copies of each object and checks their exact historical digests. The degree-only closure and the full rad/degree closure each link twice, in opposite orders, without remaining relocations. C consumers have actual dynamic symbol references to the exported values. Every run uses a 16 KiB ordinary host pthread stack between guarded pages and a 4 KiB volatile caller reserve. The rad input is read-only between guarded pages; input/scratch/output shapes and no-write behavior preserve the prior math candidate contract. Model-derived fixed value rows include 100 degree and 106 rad rows. Four runs execute 400 direct degree and 212 rad calls; do not count all as new unique original C samples. Child processes independently confirm inaccessible stack and input guards with expected faults.

**Overall HOLD.** All four concrete host guards pass, but the existing conservative static analyzer rejects degree opcode setge and the rad graph opcodes jae/jbe/setge. The whitelist and engineering threshold are unchanged. The finite runtime guard observation is not the missing conservative static proof, not complete stack safety, and not kernel deployment. This batch leaves both source providers and all production paths unchanged.

Run:
```
python3 tests/test_linux_sched_supplied_fixp_stack_v1.py \
  --compiler /path/to/compiler \
  --degree-bundle /path/to/fixed-degree-bundle \
  --rad-bundle /path/to/fixed-rad-bundle \
  --build /path/to/empty-output
```
