# Reproducing the Linux time64 source and model checks

The entry point stages a fixed, small set of files before invoking the original Python checker. It preserves the already qualified HIA, author, ABI, interpreter, independent oracle and cases. It does not enumerate the checkout, run an HIA compiler, admit an ELF object, load a subject library, execute a guest, or integrate a clock syscall.

The pinned source inputs are the 14 files from the source cohort published in commit cfe666dd78c11bb8017004c1b0b05b002a1672b5. The model mode selects the three independent files published in commit 2a0bb629bd5da64da57e772ecace95bbf64774ad, including the final R2 model test with 10 methods. The original nine-method R1 draft is not selected.

## Commands

Run from a checkout containing those inputs and this entry point. Give each invocation a new absolute output path outside the checkout. The following paths are examples and must not already exist.

~~~sh
python3 -I -S -B tools/run_linux_time64_values_v1_checks.py \
  --root "$PWD" \
  --mode source \
  --output /var/tmp/heptakernel-time64/source-check-r1

python3 -I -S -B tools/run_linux_time64_values_v1_checks.py \
  --root "$PWD" \
  --mode models \
  --output /var/tmp/heptakernel-time64/model-check-r1
~~~

The fragment works without changing the main Makefile. Its default checkout root is Make's CURDIR; LINUX_TIME64_VALUES_ROOT may explicitly override that root:

~~~sh
make -f tools/linux_time64_values_v1.mk linux-time64-values-source \
  LINUX_TIME64_VALUES_OUTPUT=/var/tmp/heptakernel-time64/source-check-r2

make -f tools/linux_time64_values_v1.mk linux-time64-values-models \
  LINUX_TIME64_VALUES_OUTPUT=/var/tmp/heptakernel-time64/model-check-r2
~~~

Checkout, Python-executable and output paths containing spaces remain single arguments. Invoke the fragment from its checkout or use Make's -C option, for example:

~~~sh
make -C "/path/HeptaKernel checkout" -f tools/linux_time64_values_v1.mk \
  linux-time64-values-source \
  "LINUX_TIME64_VALUES_PYTHON=/path/Python installation/python3" \
  "LINUX_TIME64_VALUES_OUTPUT=/path/check results/time64-source-r1"
~~~

LINUX_TIME64_VALUES_PYTHON denotes one executable path, not a command plus flags.

The root Makefile can expose the same targets with this single additive line:

~~~make
include tools/linux_time64_values_v1.mk
~~~

Both commands invoke their checker using the current Python executable with -I -S -B, a private TMPDIR, an empty PATH, a new process session, and no standard input. The --timeout-seconds argument defaults to 300 and accepts 1 through 3600. A timeout or nonzero child status remains a failure even if partial output happens to contain a passing JSON field.

## Exact staging boundary

Source mode copies exactly these 14 complete files:

- compatibility/hia-link-disjoint-toolchain-lock.json
- compatibility/native-linux-time64-values-v1-abi.json
- compatibility/native-linux-time64-values-v1-linux-source-lock.json
- docs/native-linux-time64-values-v1.md
- src/linux_dirent64_batch.hepta
- src/linux_time64_values_v1.hepta
- tests/linux_reference/time64_locked/include/linux/time64.h
- tests/linux_reference/time64_locked/include/uapi/linux/time_types.h
- tests/linux_reference/time64_locked/include/vdso/time64.h
- tests/linux_reference/time64_locked/kernel/time/time.c
- tests/linux_time64_values_v1_cases.py
- tests/linux_time64_values_v1_reference.py
- tests/test_author_linux_time64_values_v1.py
- tools/author_linux_time64_values_v1.py

Model mode copies exactly tests/linux_time64_values_v1_reference.py, tests/linux_time64_values_v1_cases.py, and tests/test_linux_time64_values_v1_models.py.

Every selected input must match its complete SHA256 pin. The same byte buffer is copied, its POSIX mode is preserved, and the source and destination are fully reread. Symbolic links and multiply linked files are refused. Final staging inventory checks use lstat and reject non-directory, non-regular entries, including FIFOs and sockets. Checkout entries outside this list, including .git and historical validation archives, are not traversed or copied. Only the new small staging tree is recursively inspected.

The wrapper and actual Python executable are recorded separately from the 14 or 3 staged project files. Their complete bytes and modes are checked again at the end. This is a fresh-process reproduction boundary; it does not claim to monitor every possible operating-system I/O primitive.

## Original checks and retained results

Source mode invokes the unchanged test_author_linux_time64_values_v1.py from its staged tests directory. Its own root is therefore the 14-file stage. Its output is the sibling result directory. The wrapper requires the original successful 7 tests, 2,218 vectors and 9 semantic IR counterexamples, and checks the detailed report's execution exclusions and unchanged-source result. All original detailed observations, mutant sources and input snapshots remain intact.

Model mode invokes the unchanged final R2 test_linux_time64_values_v1_models.py. It requires the original successful 10 tests and 2,218-vector corpus summary. This checks the independent integer/byte specification; it does not execute HIA text or machine code.

Each accepted output directory contains:

- stage/: the exact selected input files with their source modes.
- tmp/: private temporary storage for this invocation.
- input-manifest.json: complete source and stage paths, lengths, SHA256 hashes and modes.
- command.json: the precise executable, flags, environment, working directory, timeout and log paths.
- stdout.bin and stderr.bin: complete original child streams without truncation.
- report.json: actual return status, timeout state, original summary, identities, final full input reread and any failure tracebacks.
- result/, in source mode: the original interpreter's complete output.

An output path inside the checkout, an existing output, a changed pin, a failed checker, or an incomplete final reread cannot produce a passing wrapper report. An invalid output path is refused before writing there. Failures after accepting a fresh output retain the files already produced and a failure report; the command never overwrites an older result.

## Qualification scope

This new entry point needs its own invocation evidence. The published source cohort's 7 tests and the independent model cohort's 10 tests are not automatically credited as executions through this wrapper. No native compilation, object gate, decoder, library load, subject call, clock hardware operation, syscall route or guest is part of these targets. Full Linux acceptance remains HOLD and default runtime integration remains false.
