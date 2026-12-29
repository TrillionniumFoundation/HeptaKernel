# Compact ext2 in the complete current103 static graph

This is an independently named static composition against the frozen current103 root-stat image. It replaces native object index 27, the ordinary native_disk_exec_parser, with the previously qualified compact ext2 program. Every other one of the 103 native object positions must retain the original complete bytes and order. The original image and reports remain separate.

The old parser's public-name adaptation is rebuilt twice and must equal the original object exactly. The compact adaptation is also compiled twice with the original qualified views compiler. Both adapted programs' complete machine text must equal their corresponding original/compact ordinary qualified objects. The public parser ABI metadata is identical. Only the public definition and export name change during this adaptation of the compact source; the compact body intentionally differs from the original parser body.

## Binding and gates

The original unmodified current103 verify-only entry must pass in a separate Python process. The new composition then snapshots all 103 objects, substitutes the single ordinary parser, and links the exact original observer object and linker template with sealed descriptors. The fixed original metadata selectors continue to identify objects 101 and 102 exclusively.

The versioned binding checks every native byte in both ELF64 and ELF32 results. It resolves and compares all 174 native relocations with the original offset/target inventory, verifies original native order and nonoverlapping regions, and runs the original complete profile-metadata binding. Every final profile metadata byte must remain equal to the frozen image.

The original observer-provider and root-stat provider-interface checks run unchanged. The original observer-byte checker binds every allocated observer section and every resolved relocation, including data, read-only data and BSS. Original normal-return checks and the complete boot/callback stack checkers then run against the new bound images. Stack reservations, margin policy, handoff assumptions and original frozen implementations are preserved.

The previous standalone compact parser measurement does not substitute for the new complete boot calculation. Actual complete bounds come from the new static report. This build uses ordinary compilation, reuse of the original assembler output, linking and static verification.

## Public entries

~~~sh
make -f tools/ext2_readonly_compact_current103_v1.mk build-ext2-readonly-compact-current103-v1 \
  EXT2_COMPACT_CURRENT103_BASELINE=/path/to/current103/image/link-report.json \
  EXT2_COMPACT_CURRENT103_ORDINARY=/path/to/ext2-readonly-compact-native-r4/report.json \
  EXT2_COMPACT_CURRENT103_COMPILER=/path/to/qualified/profiles/views \
  EXT2_COMPACT_CURRENT103_OUTPUT=/path/to/new/static-run
~~~

Both input reports and the ordinary candidate source are pinned by the versioned ABI. The public verifier uses a new output directory, reruns the original current103 entry, checks the complete recorded compilation/link inputs and outputs, and recomputes all original static proofs. It does not rebuild the images or invoke native owners.

~~~sh
make -f tools/ext2_readonly_compact_current103_v1.mk verify-ext2-readonly-compact-current103-v1 \
  EXT2_COMPACT_CURRENT103_SAVED_REPORT=/path/to/static-run/report.json \
  EXT2_COMPACT_CURRENT103_REPLAY_OUTPUT=/path/to/new/static-verification
~~~

This unit qualifies a static candidate only. No QEMU, guest, physical page publication, new execution terminal or default runtime adoption is performed. Runtime 101/102/103 remain frozen; full Linux acceptance remains HOLD.
