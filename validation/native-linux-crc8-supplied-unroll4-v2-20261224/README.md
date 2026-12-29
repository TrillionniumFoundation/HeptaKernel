# Four-step serial anonymous CRC8 table value alternate

The original two population functions and their helper source are
byte-identical to fixed #438 bd2ef143c1df0afc65f2bf9dcb2f8abed2684cc8.
All six reference paths have exact remote Git blob and SHA256 identities.
The alternate only unrolls the accumulator by four when at least four
supplied bytes remain; each step uses the actual previous table result.
It does not assume a polynomial table or exploit a linearity property.
Both supplied buffers and every byte lookup retain original checks. The
original single-step tail and validation/no-access behavior remain.

All 512 population cases and 4,611 input cases (including 512 arbitrary
supplied tables and all lengths 0–4096) reproduce the frozen transcript.
An additional 28 poisoned-suffix boundary cases, 24 malformed refusals,
two ordinary null-empty calls and a compiled wrong-serial-dependency
negative control pass. Three native arms and three actual C O0/O2/UBSan
arms produce 15,453 calls apiece. Both original 16KiB/4KiB guard images
pass eight calls and two real guard faults each. Strict engineering
bounds 12,952 for each unchanged populate export and 10,024 for the
unrolled accumulator pass without relaxation.

Matched original C adapter and prior HIA versus alternate, sixteen
fresh-process ABBA/BAAB arms reproduce all 368,880 timing/warmup calls:
original C/alternate hot 4116.12/9191.29 ns, prior HIA/alternate hot
21502.37/8954.10 ns, a 2.40x improvement over prior HIA but still 2.23x
slower than original C. First pass after process load/corpus prep is not
physically cold cache. Actual C valid-value wrapper preserves preflight;
per-byte machine-level bounds work is not identical. Scoped numerical
strict guard passes; original-C performance gate remains open. No
adoption, actual file/network/device/security, real kernel or production.

Replay with the pinned compiler, fixed reference root and empty build:
```
python3 tests/test_linux_crc8_supplied_values_unroll4_v2.py \
 --compiler <pinned-compiler> --reference-root <fixed-root> --build <empty>
```
