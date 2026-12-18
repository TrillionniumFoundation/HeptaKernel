# Native times value snapshot: reusable build and ordinary host entry

These tools qualify the value transformation described in [the fixed source contract](native-task-times-values.md). The caller supplies four already adjusted and aggregated unsigned nanosecond totals. The single export produces four native little-endian signed64 clock-tick fields at USER_HZ=100. The tools do not acquire scheduler values, aggregate tasks or waited children, return the times elapsed clock, implement a syscall route, or access user memory.

The five frozen source175 files remain unchanged. Their ABI qualification fields describe their original source submission and are not rewritten after a later run. New compiled and host reports belong to the new source identities. The observed local180/local183 results are provenance for this implementation; they are not native qualification of these new portable tools.

## Six explicit stages

The standalone Make fragment is tools/task_times_values.mk. This candidate does not edit the root Makefile. Each target is independent: it has no prerequisite that silently runs another stage.

| Target | Operation |
| --- | --- |
| check-task-times-values-source | Regenerate the author representation and compare the entire frozen HIA file |
| prepare-task-times-values | Save the current source closure, three fresh critical ASTs, and a pure-data campaign; no native report is required |
| build-task-times-values-native | Use explicit existing Core/disjoint compilers for two identical object compiles, admission, link, full text/ABI checks, and stack analysis |
| verify-task-times-values-native | Recheck the original compiled report and artifacts; no new compiler or times entry |
| test-task-times-values | Execute the ordinary owned-buffer campaign from an explicit compiled report |
| verify-task-times-values-saved | Re-read and recompute the original observations and journal without a library load or subject call |

Run from the repository root with Python 3.12. For example:

    make -f tools/task_times_values.mk prepare-task-times-values \
      TASK_TIMES_VALUES_PREPARED_OUTPUT="build/times prepared"

    make -f tools/task_times_values.mk build-task-times-values-native \
      TASK_TIMES_VALUES_CORE_COMPILER="build/core-compiler/native-compiler" \
      TASK_TIMES_VALUES_DISJOINT_COMPILER_DIR="build/link-disjoint-compiler" \
      TASK_TIMES_VALUES_NATIVE_OUTPUT="build/times native"

    make -f tools/task_times_values.mk verify-task-times-values-native \
      TASK_TIMES_VALUES_NATIVE_REPORT="build/times native/report.json"

    make -f tools/task_times_values.mk test-task-times-values \
      TASK_TIMES_VALUES_NATIVE_REPORT="build/times native/report.json" \
      TASK_TIMES_VALUES_HOST_OUTPUT="build/times host"

    make -f tools/task_times_values.mk verify-task-times-values-saved \
      TASK_TIMES_VALUES_HOST_REPORT="build/times host/report.json"

The equivalent Python entry points require -I -S -B and assertions. The prepare CLI is --prepare-only --output NEW. Build requires --core-compiler CORE --disjoint-compiler-dir DIR --output NEW. Native recheck accepts only --verify-only REPORT. Host requires --native-report REPORT --output NEW. Saved replay accepts only --verify-only HOST_REPORT. Every output directory must be absent. Failed or interrupted directories are preserved, not resumed or overwritten.

The host target has a configurable GNU timeout, TERM, and a 30-second KILL grace. Its default 3,600-second bound is a planned cap, not a newly measured budget. Keep the original command, stdout, stderr, and exit/signal record outside the output directory as well. The standalone tools do not provide a cgroup or machine-wide memory cap. A campaign timeout cannot yield saved-PASS evidence.

## Source and tool binding

All source locations derive from the repository containing the script. No session-specific source root, compiler directory, output directory, frozen-file path, or native-report path is embedded in either tool. Compiler and report paths are explicit arguments.

A report still records absolute paths for the files actually used. A later verifier requires those original paths and exact bytes. Portability means a fresh build can run from a different checkout location; it does not authorize rebasing or editing an old report.

The builder retains the original Core/disjoint qualification procedures and original reports without rewriting them. The source closure is discovered from the current filesystem and import graph. It includes the new builder, host, Make fragment, host documentation, fixed source/ABI/author/oracle, the fixed author helper, compiler inputs, prelink inputs, and stack checker. A fixture count or whole-checkout count is never substituted for that actual closure.

Before host or saved project imports, all reported current and native-saved source bytes are checked, including the host, builder, and oracle. After imports the exact current closure is rediscovered and compared. Source-only preparation discovers its own source closure and has no compiler/native input requirement. Its expected rows and counts are model data.

The host saves its complete runtime bindings in tool/host-freeze.json within the new output directory. It binds the script and AST, Python executable, complete source identities, native report, library and full text, objdump executable, and eight original compiler-related files where a native report is provided. Phase checks reread Python, compiler, native-report, and library bindings. Each entry additionally rereads complete current/saved source bytes and the native report and library. No closure set, validation outcome, current file byte check, or saved file byte check is cached.

The standard-library ctypes bootstrap occurs before installing the audit hook, including its normal PyDLL(None) initialization. The hook is installed before any repository module is imported. Prepare permits no process or library load. Host permits one exact subject-library load. Saved permits no library load. The only subprocess accepted in host or saved is the pinned read-only objdump invocation on the complete bound linked text. No mode can run a compiler. This is an application validation guard, not a claim that Python or its standard library executes no native machine code.

## Required native graph and buffers

A fresh build must measure and verify exactly one object, one ordinary ABI record, one export, zero external relocations, and 352 metadata bytes. It compiles the source twice under an empty PATH and requires identical complete objects and empty stderr. The original prelink24 gate admits the same sealed object used for linking. Admission and shared-library inspection are native tool activity; they are separate from times subject entries.

The original report verifier binds all source copies, object text, metadata, export, gate artifacts, shared object, tool identities, and the complete standalone export call graph. The unchanged policy uses 3 * (export stack + 8) + 4096 against 65536 bytes. Exact arithmetic instruction handling is inherited from the already reviewed stack checker. Division sites remain possible arithmetic-exception sites; neither divide-exception freedom nor a full syscall stack is inferred.

Host calls use two fully allocated, disjoint ordinary roots: read48 and write32. Each has 64 allocated canary bytes on each side. All roots stay alive through final readback. Bad versions and rates are full-u64 numeric contents of valid 48-byte records. No malformed pointer, inaccessible page, fault injection, out-of-allocation length, alias control, or usercopy behavior is exercised.

The inherited campaign source plans 50 calls: 32 successes and 18 ordinary data refusals. It allocates 68 roots and has two nine-entry histories with 16 continued output uses and 16 explicit input refreshes. It covers distinct output order, exact and adjacent tick boundaries, unsigned high-bit nanoseconds, full-u64 maxima, quotients above u32, invalid complete-u64 headers, refusal preserving a prior successful output, and recovery replacing all fields. These are planned counts until the new host actually records them.

## Original observations and saved replay

The unchanged observation protocol persists ATTEMPT before FFI entry, RETURN after return, the entire raw return and both complete guarded buffers before output assertions, and VERIFIED after source/text and value checks. RETURN, RAW, and VERIFIED facts advance in memory before their journal writes. A failed counter read remains UNKNOWN; malformed retained counters are INVALID. Missing counters never imply zero attempts.

The two source checks and two whole-text checks around each completed call are distinct from model expectations. The host checks the current and saved source bytes in full, freshly parses host/builder/oracle ASTs, and compares the entire loaded text. It preserves the previous actual output during each continuous-history transition. Only the explicit input refresh changes between calls.

Saved replay requires a PASS host report, complete original artifacts and final roots, equal attempt/return/raw/verified counts, the ordered four-phase journal, every raw-line hash, exact allocations, all input/output/canary bytes, the deterministic pure-data campaign, and full signed64 output and quotient inequalities. It checks original native and host reports before and after without rewriting either. It performs no library load or subject call.

The source candidate and any pure preparation remain separate from actual new build, host, and saved results. Full Linux acceptance remains HOLD after these finite numeric-component checks.
