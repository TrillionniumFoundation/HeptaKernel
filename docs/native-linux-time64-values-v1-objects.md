# Ordinary Linux time64 object qualification

The five supplied-value time64 operations compile to one ordinary Disjoint object. The frozen HIA source is Git e47232fcc904c97aa5c8feffaf68f7e855a2cfc0, 19,589 bytes; its ABI is Git 353a7290db84ca9643426118e49bbe8f3e56b925.

The object contains five exports, five metadata records, no imports and no relocations. The source has 12 functions, 60 blocks and 262 instructions. The original Disjoint limits remain 128 functions, 1,536 blocks and 8,192 instructions.

## Fresh compilation and saved readback

Use the separately qualified Core compiler and Disjoint directory, a fresh absolute output outside the checkout and tool directories, and a private TMPDIR outside those inputs.

~~~sh
python3 -I -S -B tests/linux_time64_values_v1_build_support.py \
  --core-compiler /path/to/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /path/to/qualified-tools/disjoint \
  --output /var/tmp/heptakernel-time64-object-r1

python3 -I -S -B tests/linux_time64_values_v1_build_support.py \
  --verify-report /var/tmp/heptakernel-time64-object-r1/report.json \
  --output /var/tmp/heptakernel-time64-object-readback-r1
~~~

Fresh mode verifies original compiler receipts, snapshots complete source bytes and modes, compiles the subject twice with empty PATH, and requires identical objects. It compiles and runs the unchanged ordinary prelink gate once, links the subject without loading it, and analyzes all five complete export graphs.

Saved mode uses the same frozen source and tool paths recorded by the original report. It rereads source, objects, gate output, complete linked text, metadata, process records and modes, then runs one read-only decoder to recompute every export's stack bound. It does not compile, call the gate or load the time64 subject. Its output must be disjoint from the graph directory.

Seven original object, text-binding, admission, stack, process, file and import helpers are retained as complete functions. The original Core-only qualification prefix and Disjoint validator remain in effect. Their provenance module is read as source data with its complete hash fixed; its prior multi-object graph is not imported.

The new observation layer retains actual argv, status and complete compiler/linker/symbol/decoder streams. It also saves the decoder's complete temporary .text input. For the original text-mode decoder call it captures bytes, then applies the same universal-newline conversion for the unchanged parser.

## Actual observed cohort

The fixed builder is Git bd56ecc9972c443d7f9ef1bb3a0598a456580b24, 53,874 bytes, SHA256 bf4a79139434e9bbe07920b9417a46da54cf0ea4dfecc835792746aa67440b9d.

| Phase | Actual durable job | Result |
| --- | --- | --- |
| Source/tool preflight | 1a2a1a2b808-d253-10bac | PASS; 57 declared/read sources, 12 project modules, 9 qualification files |
| Fresh build | 1a2a1a6095d-d253-10c25 | exit 0; 3 HIA compiler processes, 1 ordinary gate call, 1 decoder |
| Independent saved readback | 1a2a1a92a77-d253-10c70 | exit 0; 1 decoder, 0 new compilers or gate calls |

The source inventory includes validation and provenance inputs. Original helper calls directly read 50 files; complete frozen-input verification reads all 57. This bounded inventory does not claim every file is a minimal functional compiler dependency. All source/tool bytes and modes remained unchanged.

The preflight recorded one CPython ctypes.dlopen(None) initialization before its strict no-child/no-additional-ctypes phase. Fresh mode separately observes the original gate.so loader and libc input transport. No time64 subject library was loaded or called in this cohort.

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| Subject object | 15,968 | 90f7586003b018c5b5926e021dd52362153eea9f958517faab8dfc08c69fe870 |
| Linked ELF | 27,416 | 49f082b1cf8ee81cb57a0fa67ee5240431c11f2f70cb1e8d16d1d23a24077e8b |
| Complete subject .text | 13,338 | a29c9d8e008f5ca7b93d953c085c586edb32ecc522f0a73ce16886224781ad1e |

ABI metadata occupies 1,632 bytes. The original fixed stack capacity is 65,536 bytes. Every bound uses required = 3 * (complete export body bound + 8) + 4,096.

| Export | Body bound | Required stack |
| --- | ---: | ---: |
| native_linux_ns_to_timespec64_v1 | 2,984 | 13,072 |
| native_linux_timespec64_to_ns_v1 | 3,176 | 13,648 |
| native_linux_timespec64_validate_v1 | 2,296 | 11,008 |
| native_linux_timespec64_compare_v1 | 3,128 | 13,504 |
| native_linux_timespec64_add_safe_v1 | 3,352 | 14,176 |

All five complete graphs passed with the original policy. The maximum required stack is 14,176 bytes, leaving 51,360 bytes of the unchanged capacity beyond that already reserved bound. Saved readback reproduced the complete stack result and preserved all 116 original graph files, 57 sources and 9 qualification files.

Original source controls and independent model suites are separate cohorts and are not rerun or recounted by the builder. This object cohort makes no time64 native conformance calls, clock hardware accesses, syscall routes, privileged subject operations or guest executions. Kernel/default-runtime integration and full Linux acceptance remain open.
