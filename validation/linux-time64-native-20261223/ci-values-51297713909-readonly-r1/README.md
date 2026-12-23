# CI values artifact: allocated ELF section rejection

Read-only inspection of artifact 17647899290 from run 51297713909, job 158474194556, head b97aeccdd1e2bce83ac6cd4323aac7bf7475bfdb.

The original ZIP is 2,838,351 bytes and SHA-256 8d3c26b33ac80190e8019edc48ae16ad87f1908ba8b969fdf235f2a2b4993dcb. All 211 ZIP members were bounded and read as data (14,657,760 uncompressed bytes); links, special entries, unsafe paths and encrypted entries were rejected. The original ZIP remains at the task root as artifact.zip.

The subject shared object values-build/admission/linked/native_linux_ns_to_timespec64_v1.so is 27,416 bytes, SHA-256 49f082b1cf8ee81cb57a0fa67ee5240431c11f2f70cb1e8d16d1d23a24077e8b. It contains a nonempty allocated .hash section: SHT_HASH=5, SHF_ALLOC=2, offset/address 0x1c8, size 44 bytes. The exact archived validator a9bd03c973791df6c65a256b088cc78da2126b30 permits only .text, .dynamic, .dynsym, .dynstr and .gnu.hash for such sections. The subject also contains .gnu.hash. Thus .hash violates the unchanged allocated-section gate. The gate.so copy has its own .hash section, but the reported failure is the later subject text_binding validation.

The original values build report is FAIL/AssertionError(), not COMPILED. It retains two successful subject-compile receipts, prelink code 0, the exact linked-library/text binding, and an empty native-observations list. Its v1 helper loads the subject with vectors=[] before the later text_binding check. This inspection does not load or call it.

No original ld argv receipt, linker-tool identity or raw linker streams are present in this artifact. The exact archived observe_generic source defines the command prefix ["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack", "-o", str(shared), *map(str, objects)]. It has no explicit --hash-style setting. This is a source expression, not an invented recording of runtime object/descriptor arguments.

Reader R1 failed because it expected section tables in all ELF files, including sectionless original compiler images. Its request/status/streams are preserved. R2 records those non-subject headers separately and keeps strict section-table parsing for the subject .so. No archived source/module or program was imported or executed. New compiler/decoder/gate/load/subject/guest/workflow mutations are all zero. Only this values artifact was inspected; no assertion is made about the raw ELF sections of the other six jobs.

Signed transport URLs and headers remain private. Public diagnostic records contain the verified archive identity and download outcome but intentionally exclude credential-bearing transport request data.
