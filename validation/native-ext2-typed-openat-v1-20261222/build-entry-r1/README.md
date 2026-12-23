# Typed openat developer entry points: five Make dry runs

This package preserves the exact candidate Make fragment, build guide, full baseline/candidate Makefile, input CLI sources, and five real GNU Make dry runs. It does not contain new source-control, model, compiler, decoder, ABI-gate, native-subject, privileged or guest execution.

## Actual scope and result

The successful durable job is `1a2a16507f7-d253-10348` (exit 0, no cancellation or timeout). It started exactly five `/usr/bin/make` processes, each with `-n`, an explicit `-f` pointing only at the copied byte-identical new fragment, disabled built-in rules/variables, and a controlled environment. All five returned 0 with empty stderr:

| Target | Saved stdout bytes |
|---|---:|
| `check-ext2-typed-openat-v1-source` | 3494 |
| `check-ext2-typed-openat-v1-models` | 2307 |
| `restore-ext2-typed-openat-v1-tools` | 2578 |
| `build-ext2-typed-openat-v1-graph` | 3638 |
| `verify-ext2-typed-openat-v1-graph` | 2738 |

The source cwd, fragment path, all output paths, Python executable placeholder, and the three explicit compiler paths contain spaces. Shell-token parsing of the printed commands preserves those values as single arguments. Saved verification prints only the original builder's `--verify-report` interface, with no fresh-build arguments or unsupported `--output`.

The Python/compiler/report paths deliberately do not exist. No output or temporary directory named by a recipe was created. The fragment contains no parse-time shell/load/include operation, recursive Make, or forced `+` recipe. The full project Makefile was read only for byte identity and append-only comparison; it was never parsed by Make. All 15 original candidate/input/publication files retained their complete bytes and modes; the fragment copy and Make binary also remained identical.

The successful report is `work/dry-run-r2/report.json` (41,485 bytes, SHA256 `5554dc8efa9457ca8a03b40225812d24df162e88be01fdc200f1581ca222bbcf`). Each child has its exact argv/cwd/environment, complete stdout/stderr, return code and elapsed time in the raw package. The dry-run driver admits only those exact five Make commands.

## Preserved first wrapper failure

Job `1a2a163d11d-d253-10306` exited 1 because the launch composer selected the literal Python `-c` option instead of the driver code argument. Python raised `NameError: name 'c' is not defined` before importing the driver or launching Make. It has zero Make invocations and zero recipe executions. Its request, original terminal and complete stderr remain unchanged in this package; it is not relabeled PASS. The corrected driver performed only the five approved dry runs.

## Candidate and original interfaces

The three candidate files are `tools/ext2_typed_openat_v1.mk`, `docs/native-ext2-typed-openat-v1-build.md`, and a complete Makefile consisting of original Git `fe4e0544545f1c22eefde6ec62058ad37c3426a0` plus 109 bytes containing one comment/include. The actual candidate Git identities are recorded in the summary.

The original routed-read fragment at fixed source checkpoint `f34c1d1e04518c1d9176e8d08b4fbadd2578e742` is Git `e14963cd04d3c46aada85f2054ee547ff8bd028e`. A 41-character draft identifier was corrected by fetching the actual file at that checkpoint; the originals and correction are preserved.

The builder interface was read from actual blob `9d390a612d6167c4afa048bb528c754096808cf9`, subsequently published by root at `afb6b32d610bd3ed609eb0f891e4e9c8f20ed6c7`. The source checkpoint is `a8d350f92bcee7861bc659fd06f8955bbece91e0`; the independent models are at `f34c1d1e04518c1d9176e8d08b4fbadd2578e742`. This package's command expansion does not claim that the ordinary eight-object graph compiled or passed stack qualification.

## Archive integrity

The artifact index lists every regular member with size, SHA256, Git blob identity and mode. The packer rejects unsafe/duplicate/special members and rereads every complete member against the original file after compression. Archive-integrity PASS is independent of the historical wrapper failure and of future producer qualification. The pack operation adds no behavioral execution credit.
