# Owned directory copyout: compiled candidate

This capsule preserves **2 actual native compiler invocations, 0 native caller
entries, 0 privileged entries, 0 native gate calls and 0 guest boots**. It
qualifies the separate User-view source/object compilation and saved reread;
it does not qualify a runtime route or full Linux acceptance.

## Preserved original attempts

| Directory | Recorded result | Compilations |
|---|---|---:|
| copyout-compile-r1 | FAIL before compilation: misspelled compiler directory | 0 |
| copyout-compile-r2 | COMPILED: two identical actual User-view objects | 2 |
| copyout-saved-r2 | PASS: complete independent saved reread | 0 new |

Every file from these directories is included unchanged. R1's available
on-disk evidence is its original FAIL report; raw setup-process streams were
not saved and are not fabricated. R2 contains the exact source, both compiler
stdout/stderr streams, commands and exit statuses, original object and all 67
source-input snapshots. Its 34 source functions yield 5 User-view ABI records
and 3 external relocations. The sole privileged import remains the original
`native_disk_init_usercopy`; ordinary imports are the frozen field planner
and original usercopy planner. No privileged whitelist changed.

| Identity | Bytes | SHA256 |
|---|---:|---|
| HIA source | 114660 | `6ad11c5ca806a4aa9fc23feb6d00c7e6905171cef80d5549775ff0bcaf976342` |
| Native object | 100432 | `998844afb64809c8c6d61fe4fccf133bb36928ef78e0946818b860cce32ef9d7` |
| Native text | 97765 | `94c21b9cb49cfe68a62312b81ebfc022d0cc95bb7f28f439ba8abdcd6c8ff200` |

## Separately scoped static reviews

The complete source atomicity review, native-corpus stack report, linked-image
stack report, their scripts and object inventory are archived. They use 12
externally compiled objects. That graph's historical compilation activity is
separate from this caller's two-compilation campaign. Static review invokes
no HIA compiler and executes no native entry.

The unchanged analyzer checks 300 reachable functions, 89088 instructions and
all 10 external edges. Native peak is 31928 bytes. The linked ELF32/64 proof
binds every original object byte and relocation and proves 24 bytes of entry
debt at all 9 native sites. Total peak 31952 requires 3×31952+4096=99952 bytes,
within the fixed 262144 allocation including its 64-byte bottom guard. Calls
are aligned and returns balanced. RBX and R12–R15 have no direct writes;
the unchanged analyzer checks RBP save/restore and protected frame slots.
This is a synchronous software stack proof; it grants no
guest, CPL3, interrupt, nesting or general exception-recovery credit.

The linked R1 fixture lacks an explicit replay-result guard before finalize.
The controller refuses invalid replay state, and the guest author was told
to add the transport guard. The precise missing check is immediately after
the replay `invoke` and `emit_record`, before selecting entry 8/finalize. This
observation concerns the separate fixture, not the frozen caller source.
Later linked images require fresh evidence. No corrected guest or guest
execution is claimed in this capsule.

The source review found no concrete phase/control or refusal-atomicity defect.
Independent functional observations remain required. The original terminal
uses checked physical aliases; arbitrary page-fault recovery and exact Linux
fault-byte equivalence remain unqualified. Default adoption and 327-page
workspace/retirement work remain separate.

## Reproduction and prerequisites

The separate `tools/ext2_dir_owned_copyout_compile.mk` provides compilation
and saved verification targets. It and the component document were added
after the historical build and remain outside its frozen 67-file closure.
The direct interface is:

```sh
python3 -I -S -B tests/ext2_dir_owned_copyout_build_support.py \
  --user-views-compiler-dir /path/to/user-views-compiler \
  --output /fresh/copyout-build
python3 -I -S -B tests/ext2_dir_owned_copyout_build_support.py \
  --verify-report /fresh/copyout-build/report.json
```

The released User-view compiler profile, twelve static-review objects,
linked review ELF files, Python, GNU objdump and unchanged stack checker and
policy remain external. Every prerequisite has an unchanged reread identity
in the manifest. This is not a whole-toolchain or guest-build archive.
Historical absolute paths retain provenance; snapshots retain exact source
bytes. Existing compiler locks/qualification checks remain required. The
temporary reconstructed corpus and object snapshots can be reproduced from
the identified external objects with the archived scripts.

## Archive custody

The archive has **83 regular members / 2256628 original bytes**. Its
manifest binds each exact length, digest, file mode and original path.
Readback reopened the compressed file, compared every member byte-for-byte
with its original and checked exact complete directory sets, with no extra
or duplicate entries. All external prerequisites were reread unchanged.

Archive: 206836 bytes. SHA256:
`dd2d456c5647ce8d63b9612713eb0a8ef118f7d5e1ab4c2684a7a426688dde70`.

Packaging added no compilations, native calls or guests. Acceptance remains
HOLD; independent oracle and guest qualification are separate increments.
