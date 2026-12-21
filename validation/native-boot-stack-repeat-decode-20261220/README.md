# Exact-byte REP disassembly compatibility

The boot-stack analyzer accepts the explicit default-segment spelling used by
older GNU objdump versions and the implicit spelling produced by GNU Binutils
2.46. Both spellings must match one of the same four exact instruction
encodings: `f3 48 a5`, `f3 48 ab`, `f3 aa`, or `f3 a4`.

This resolves the repeated-string-instruction parsing refusal seen while
building the disk-init context-start component with Binutils 2.46. The modeled
instructions do not change stack debt. Other REP operations, operand widths,
address-size prefixes and inconsistent byte/operand pairs remain rejected.
The 65,536-byte stack, three-times margin and 4,096-byte reserve are unchanged.

## Recorded checks

`report.json` records the actual checker, test, policy and decoder identities.

- 4 checks decoded the actual machine bytes with the available objdump.
- 8 checks replayed both explicit and implicit segment spellings and required
  the identical function-analysis result.
- 24 checks rejected an operand rendering paired with another instruction's
  bytes.
- 8 checks rejected other operations, widths or prefixes.

All 12 positive checks and 32 rejection checks passed. No tested machine code
was executed. This report qualifies this parser compatibility change; runtime
images retain their separate build and guest qualification requirements.

## Reproduce

```sh
python3 -I -S -B tests/test_disk_init_boot_stack_repeat_decode.py \
  --output build/boot-stack-repeat-decode
```

Use a new output directory. The recorded report was produced in a dedicated
AI MAX checkout; its absolute paths identify those original inputs.
