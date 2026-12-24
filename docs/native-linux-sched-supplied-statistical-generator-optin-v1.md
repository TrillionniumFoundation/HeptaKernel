# Original public upstream numerical generator and ordinary scalar replay

An independent opt-in replay of the original public C coefficient generator from Linux, exact Documentation/scheduler/sched-pelt.c at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, blob 38ff53dcf35265b5a361abfa85a62b483352654d. The source is unchanged; compiler renames its original void main symbol and a normal test-only C main wrapper calls it and returns zero. Fresh O0/O2/UBSan actual generator executables emit byte-identical retained stdout (SHA c7dcbbc1c83c1749cc5fa5608c74c96099dc9416ae340d67c8e0a3873bef2e63), exact 32 coefficients and original maximum 47742, period 32. Independent Decimal100 arithmetic matches all coefficients floor((2^32−1)2^(−i/32)); separate exact integer recurrence reaches the same fixed point in 347 steps. This is pure arithmetic and does not read actual time or scheduling.

Manifest pins six source paths: original generator, original table and scalar C/header sources, two already-qualified ordinary HIA scalar modules. Replay from a clean exact bundle:

```sh
python3 tools/replay_native_linux_sched_supplied_statistical_generator_optin_v1.py \
  --bundle <clean-manifest-bundle> --compiler <exact-qualified-compiler> \
  --build <empty-output-directory>
```

Native scalar typed closure has two exact objects and two actual PLT32 relocations; two cold same-order identical images and reverse-order real link. All 32 generated coefficient values observed directly in native scalar output, 10,095 original C/model/native decay cases and 6,057 original C/model/native segment cases (all admitted periods and cutoff neighbors) across the three images. These counts include different supplied inputs, not unique original kernel function coverage. Actual missing-provider link and changed-source rejection. Both independent remote-derived clean bundles plus independently fetched original generator produced byte-identical full receipt SHA256 8347d58f973f02e3e71f78b732db75f91d675415c69e2907382891fd201dca2b.

No actual scheduler, timer, task, CPU, live state or control path, no original kernel replacement, no default CI or production deployment. Only original published coefficient generator and independently supplied scalar arithmetic.
