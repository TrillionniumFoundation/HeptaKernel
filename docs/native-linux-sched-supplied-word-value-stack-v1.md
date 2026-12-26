# Existing anonymous integer word-value providers: actual guarded stack

No subject source is modified. This standalone supplementary test uses the four exact historically qualified HIA numerical providers and their exact pinned existing providers, with two cold identical objects and opposite link orders. No actual text/memory scan, addresses, hardware, system, security or kernel usage is present. The guard exercises only caller-owned short anonymous value result records; no original C corpus is rerun or newly counted.

Each group has two actual compiled C consumers and 16 KiB host pthread stacks bracketed by inaccessible pages, with a 4 KiB volatile caller reserve. Each child fault-control confirms both inaccessible stack guards. All eight actual guard runs pass, totaling 272 calls (37+41+19+39 per link order), including representative value and no-write rows. The preexisting conservative static decoder and engineering threshold are unchanged.

| Standalone group | SP bound | Old engineering formula | Static and guard disposition |
|---|---:|---:|---|
| Generic word zero-mask | 5888 | 21784 | HOLD, actual guards PASS |
| Generic zero_bytemask | 4224 | 16792 | HOLD, actual guards PASS |
| Distinct 64-bit mask projection | 4000 | 16120 | PASS at the existing standalone gate |
| Original byte-count mask macro | 4416 | 17368 | HOLD, actual guards PASS |

Overall HOLD with three of four standalone bounds still above 16 KiB. The concrete host guard does not replace the conservative static threshold. The prior composed graph HOLD is separate and unchanged. No production or real kernel acceptance is asserted.

Replay:
```
python3 tests/test_linux_sched_supplied_word_value_stack_v1.py \
 --compiler /path/to/compiler --source-bundle /path/to/pinned-bundle \
 --build /path/to/empty-output
```
