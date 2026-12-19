# PIT elapsed lower-bound timespec64: original ordinary C unit

This packet preserves the complete original arithmetic composition run owned by ROOT. The target was the new HIA export `native_pit_epoch_elapsed_lower_timespec64`, linked by the ordinary GCC driver to the unchanged, previously qualified `native_linux_ns_to_timespec64` provider. The source commit recorded by the original preparation is `ae2d7ccd53fea55165b38628e81035de9cb53834`.

The original result is **PASS_FINITE_NATIVE_PIT_ELAPSED_LOWER_TIMESPEC64**. This packet's reviewer read saved bytes and independently recomputed receipt and ELF relationships. The reviewer did not replay the three original Python methods, invoke a compiler, launch the unit, call either export, or resume any stopped ordinary32 path.

## Original result and complete call accounting

The exact 1,016-byte `unit.stdout` is one JSON object plus its final newline. It equals the complete frozen recipe serialization, not merely a success prefix. The actual report, preparation record, original postcheck terminal, and complete stdout agree on these observations:

| Group | Vectors | Outer export calls | Short buffer | Success | Invalid tuple |
|---|---:|---:|---:|---:|---:|
| all_delta_translations | 2,048 | 122,880 | 98,304 | 24,576 | 0 |
| all_quota_edges | 2,048 | 122,880 | 98,304 | 12,288 | 12,288 |
| boundary_and_sentinel | 50 | 3,000 | 2,400 | 204 | 396 |
| fixed_seed_full_width | 256 | 15,360 | 12,288 | 0 | 3,072 |
| Total | 4,402 | **264,120** | **211,296** | **37,068** | **15,756** |

Each call compared the typed `uint32_t` result and every byte of a backed 135-byte allocation. The original fixture reports **35,656,200 allocation bytes compared**. It used 20 view lengths and three address skews, with 16 independent literal oracle sanity cases before target calls. The lengths cover 0 through 15, then 16, 17, 31 and 64; skews are 0, 1 and 7. All pointers refer into the real local allocation.

The finite cases cover every delta 0 through 511 in four admitted translations, all quota endpoints 1 through 512 with admitted and rejected tuples, explicit 0/1/512/513/MAX quota and rollback/sentinel boundaries, and a fixed full-width sample. They do not exhaust every possible u64 tuple. The oracle uses signed/unsigned 128-bit integer rational quotient/remainder decomposition. The target and provider were ordinary statically linked functions; no custom loader, gate or guest was involved.

## Complete original terminals

| Original operation | Saved tool chunk | Exit |
|---|---|---:|
| Staging and preflight, data only | ef6927 | 0 |
| One GCC compile/link driver | 1f399b | 0 |
| Original linked-byte review, data only | 9823bf | 0 |
| One ordinary unit process | eab98d | 0 |
| Original complete postcheck, data only | 57a90f | 0 |

`terminal-records.json` retains the first four full records and the exact compiler/unit launch specifications. `postcheck-terminal.json` retains the fifth full terminal, including the identity of the complete actual report. The compile and unit runs completed in their original calls; there are no continuation session IDs. Both compiler streams and the unit stderr are empty. Their empty bytes are retained.

The original compile/link budget was 45 seconds and the unit budget 20 seconds. The preparation, recipe, report and retained launch strings agree on the entire argv and environment. ROOT observed one C driver invocation and one unit process; this new composition used zero HIA compiler invocations and did not rebuild the provider. The earlier two deterministic HIA builds belong to the separate compile packet.

## Whole identity and linked-byte joins

| Input or retained result | Bytes | Git blob |
|---|---:|---|
| Frozen C fixture | 14,291 | 6c1f8604cd8b2c78f785385e4acc1f8f4f8bfeec |
| Frozen expected recipe | 8,702 | d366b3fa940533dfa0f7f0f81adfbb4a47fba3b9 |
| PIT object | 3,056 | e75bdda9de06b0757b94945324afdb736cdac9fd |
| Unchanged ns-time-pair object | 3,968 | e34be1f63e9d662bcd92c354c760db0689ce061f |
| Linked ordinary executable, retained as data | 26,320 | 5003328f237d139befa38d645b066c183e660af8 |
| Complete actual report | 7,969 | 2f1883f1cead803bfaa837781e0fe96cf83577aa |
| Complete stdout | 1,016 | ff9b85522b378dcd27a07054761ec17a62d23693 |

Every file's complete byte count, SHA256 and Git blob identity appears in `original-files-manifest.json`. Original mode, device/inode and size/time statistics are preserved separately as decimal strings. All 22 originals were completely read, then completely read again and compared with their pre-read state.

The independent data review recomputes ELF64 section and symbol boundaries directly from both objects and the ordinary executable. It anchors each module using the original object export and its linked symbol, then checks the entire 1,540-byte PIT text and 2,476-byte provider text, a total of **4,016 HIA text bytes**. Only the original four-byte PLT32 patch at PIT text offset **1333** differs. Its signed displacement is independently derived as **2549** and resolves to `native_linux_ns_to_timespec64`; the opcode and original relocation type/symbol/addend are checked. All remaining candidate text bytes and every provider text byte match.

The entire linked `.hia.abi` equals the ordered concatenation of both complete 672-byte contributions: **1,344 bytes**. All three public export anchors and sizes agree. The review is a comparison of saved ELF bytes, not a runtime memory snapshot or a disassembler proof.

The nine staged input files, original source/report joins, complete GCC driver identity and executable remain unchanged through the original postcheck. This reviewer also whole-read the current recorded GCC driver and checked it against the same fixed identity, without executing it.

## Complete originals archive

`original-files.tar.gz.base64.txt` contains **all 22 original regular files, totaling 115,230 payload bytes**. It includes both object binaries, the linked executable, all three original data-method sources, all original terminals, streams, reports, recipe, ABI and HIA/C source inputs. The three binary files are retained inside the archive as bytes. The other **19 exact UTF-8 originals** also appear as directly reviewable files in this directory.

The archive uses GNU USTAR with sorted names, zero uid/gid/mtime, original file modes, complete padding and no links or extension headers. The base64 text is canonical, has one final newline, and has been decoded in full. The verifier binds exactly one deflate stream, its complete gzip trailer/EOF, whole CRC32 and size, and the complete decoded tar. It validates every header checksum, name, mode, length, payload identity, payload byte equality, padding and final zero EOF area. It also rechecks every original file and all 19 standalone text copies. It does not extract files to the filesystem.

The decoded raw tar and gzip are local preparation products. Their full identities are in `archive-verification.json`; the canonical base64 is the repository deliverable. The original GCC binary and system SDK are not members of the 22-file scene; their recorded driver identity is preserved, not an invented complete toolchain archive.

## Data-reader execution and retained correction

The independent saved-evidence reader completed at chunk `af0b95`, exit 0. Archive creation used one ordinary data-only tar call `15ecaf` and one gzip call `68a241`, both exit 0.

The first archive reader, chunk `06a994`, rejected GNU USTAR's all-NUL unused device fields because its octal parser initially required a digit. This was a reader-format assumption, not an original unit failure. The first reader source and full failed terminal are retained as `verify-archive-method-initial.mjs` and `archive-verification-first-failure.json`. The exact one-block repair accepts only all-NUL unused device fields or explicit octal zero. `archive-reader-revision.json` binds the before/after sources and replacement. The final archive reader completed at chunk `fca9eb`, exit 0, and checked the entire unchanged archive. No original method, compilation, link or unit was rerun.

The fixture source had already received K's independent peer, READY blob `58d76b6ef94156ee77535308097c1ff996c1a580`, with no finding. This packet's saved-run review is separate from that source peer and does not count its own repeated arithmetic cases as new native observations.

## Scope retained

This establishes a finite ordinary C arithmetic composition of this PIT lower-bound function and the ns-time-pair provider, with backed-buffer checks and complete saved linked text/metadata checks. It does not establish a full 64-bit RAX result, directly instrument internal provider call counts, exhaust all u64 inputs, observe live loaded memory, exercise PIT hardware or a real clock, adopt a kernel caller, implement a time syscall, boot a guest, or close the full Linux rewrite. The caller still must establish successful same-generation active clock snapshots and the stated hardware-profile assumptions before treating an epoch difference as elapsed physical time.

The source ABI's earlier source-only qualification fields are retained unchanged as historical source evidence; this actual report supplies the later finite native observation. The tenth catalog row can cite this report without changing those historical files.
