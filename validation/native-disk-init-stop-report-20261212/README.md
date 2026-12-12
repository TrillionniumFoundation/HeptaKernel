# Native stop reporting in the default runtime

This checkpoint replaces the default runtime's assembly diagnostic strings,
hexadecimal conversion and debug-port writes with the original native HIA
owner in `src/disk_init_stop_report.hepta`. Its parent is
`6986cf4e03d8f56c6574ba2dc4442f1795ccbd29`.

The 50-object image contains 32 ordinary, eight boot and ten privileged
objects with twenty external native call sites. Its ELF32 SHA-256 is
`4bbf436f3880332837b90874f92d23ca36383d5262aabfbab2ad335245b20964`.
Complete native text, both executable image forms, the original diagnostic
stores, aligned call, result publication, exact RSP/R12 restoration and final
unconditional halt are bound before testing. Assembly still owns exception
capture and terminal halt.

| Campaign | Measured result |
| --- | --- |
| Ordinary disk runtime | 12 boots; 308 syscalls and returns |
| Read-only disk runtime | 12 boots; 308 syscalls and returns |
| Process exit | 6 boots; 150 syscalls, 144 returns, 54 fstat calls |
| Early CR3 caller refusal | 4 boots; all 50 native objects unchanged |
| Actual CPL3 exception stop | 4 boots; UD2 delivers #UD(0), DPL0 INT3 delivers #GP(26), on both PC and Q35 |
| Independent stop reporter | 18 boots; 16 successful calls compare 1,056 output bytes, two IF-enabled calls refuse without output |

The default-image campaigns comprise 38 boots and 766 syscalls with 760
returns. Twenty-four fatal stops invoke the reporter once and produce
1,584 independently compared debug bytes. Continuing user execution and
ordinary process exit leave its call record zero. The four exception boots
independently observe the hardware exception log, all fifteen integer
registers, the complete 176-byte original IST frame and 256-byte fault record,
the original RSP and callee-saved registers, saved R12 and aligned call-return
slots. Loaded user pages, private syscall stack and immutable runtime bytes
are also compared. None of these tests claims fault recovery or signal delivery.

One initial build failed because the selected privileged-object count still
expected nine objects. The source assertion was corrected to ten, a new
immutable revision was built and every successful guest campaign used that
new image. Both build revisions and their exact source snapshots are retained;
the failed attempt is not counted as a successful qualification.

The two `evidence.tar.xz.001` / `.002` parts reconstruct one unchanged xz archive
that retains complete build revisions, all six guest campaigns and
the full-acceptance check. `artifact-index.json.gz` records every archive
member's original path, size and SHA-256; every member was read back and checked.
`summary.json` records the archive identity and measured totals. The artifact
paths in retained reports are original execution paths; use the index when
relocating an extracted capsule.

The closure checker was rerun after restoring all 102 referenced historical
evidence files unchanged from Git. Their evidence hash diagnostic count is
zero. Complete Linux acceptance remains **HOLD**: seventeen whole-system
gates, 422 x86 syscall-table obligations and 347 source-family obligations
remain pending, and 41 target-source files still contain non-HIA code.
No whole-system gate or syscall obligation is closed by this checkpoint.
Physical-hardware qualification and a remote CI passing result are not claimed.

Reassemble before extracting:

```sh
cat evidence.tar.xz.001 evidence.tar.xz.002 > evidence.tar.xz
tar -xJf evidence.tar.xz
```

The reassembled archive SHA-256 is
`20cf92fb7146ba0edf0a9433530e485b73a27615515c8f810c1b95548480bdcb`.
Individual part identities are recorded in `summary.json`.
