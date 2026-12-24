# Qualified Kconfig profile union r7
The previous r6 63-profile historical aggregate is byte-for-byte reassembled
from its real original evidence. Six additional genuine named profiles have
been added: MIPS64, generated RV32, ppc64 BE, ppc44x 32 BE, SPARC32 v8, and
explicit UML i386. Each has two independently fresh original Kbuild runs,
42 upstream testconfig checks, target object evidence and preserved negatives.

The actual rejoined inventory is 69 profile observations, 22 distinct ARCH
requests, 19 physical source directories, 117,498 membership rows, and 1,897
unique observed include paths (intersection 1,684). The six extra profiles add
10,266 actual membership rows but **zero new unique include files**. The original
46 lexical candidates not observed remain unobserved; this is not proof of
unreachability. There is one actual observed nonlexical include in both unions.
Explicit Hexagon v60, original Hexagon v2 HOLD and Xtensa target HOLD remain
separate from this qualified historical aggregate. No new physical architecture,
all-config claim, or HIA/kernel implementation certification.

Replay:
```
python3 tools/linux_kconfig_evaluated_inventory_r7.py --validation-root validation \
  --expect validation/linux-kconfig-evaluated-inventory-r7-20261224/report.json
```
Both actual offline runs reproduced the exact report. Using the historical r6
report as the expected r7 report returned nonzero, rejecting the wrong denominator.
