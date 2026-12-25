# Anonymous copied-byte segment projection: multiply-mask reflection

This is a mutually exclusive scalar alternative to the previous already strict byte-segment candidate, not a production path. All input checks, preflight, logical-byte mapping, errors, immutable supplied-value bounds, same-name ABI and unchanged field alternative remain as before. The only source change replaces its local 8-bit reflection helper with an inline exact unsigned arithmetic reflection:

```text
r(x) = ((((x*0x0802)&0x22110) | ((x*0x8020)&0x88440))*0x10101 >> 16)&255
```

For 0 <= x <= 255, the maximum intermediate product is 45,902,460,240 < 2^36. The independent finite check compares all 256 input bytes with explicit reversed bits, every valid segment offset/length with the original bit-by-bit update and extraction (514,048 cases), and all 512 offset/width partitions. Identity transcript exactly equals the v1 segment receipt.

Two independent complete cold replays yield byte-identical report SHA256 0cf8f16ccebce8d5eb903acbf5610b73a37f404fbfdb39068caa2764dbd7ab47. Original 2,889 scalar and 512 field differential rows, original C profiles and transcript SHA, original KUnit adapter and no-write/negative controls remain exact. Both link order strict checks pass all four entries, with the same actual 16 KiB stack and 4 KiB reserve, six calls and two guard faults per link order. Scalar conservative bounds are 14,968/16,360, larger than the prior 14,344/15,688 candidate; the unpack entry now has only 24 bytes of conservative headroom. The historical low-stack option remains preferred on tighter stacks. No fallback or threshold relaxation was introduced.

Fresh same-caller ABBA/BAAB timing: each round 832,032 timed and 80,892 separately checked calls. Against v1 segment projection, v2 hot median improves 1.35x and 1.08x; first-pass factors 1.75x and 0.89x (mixed). Against the original per-bit strict alternate, hot 2.80x and 3.28x; versus original optimized C still 3.07x and 3.74x slower. Different pairs/runs are not interchangeable, and concurrent activity contributes timing noise. This evidence does not satisfy C performance parity and does not justify replacing the smaller v1 stack alternative. Both variants and prior failed/qualified evidence retained. No actual hardware, system, device or register operations.
