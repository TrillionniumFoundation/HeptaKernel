# Existing per-CPU objects: one native CI campaign

## Deliverable and current state

This package stages one Linux GitHub Actions campaign for the four already compiled READ, ADD, SUM and COMPARE objects. It contains the inactive collector `tools/check_linux_percpu_views_native_ci.py.in` and inactive workflow `.github/workflows/linux-percpu-views-native.yml.in`. The corresponding active paths are the same names without `.in`. The root collaborator controls activation. This source package has not been parsed as Python or YAML, executed, or used to start a CI run.

The collector is 412ff0bb15a6606cf4e7bc9fc88e348fd306e8a7 (68873 bytes) and the workflow is 0dba0241207d0ded74787a1a85b8e509e0e7b95d (11437 bytes). Every fixed source and original object has a complete byte identity in the input catalog. The collector requires its own source and workflow to match the two identities observed at the exact checked-out HEAD.

## Native interface and numerical scope

The eight original exported wrappers take four x86-64 machine arguments: an input pointer, input byte length, output pointer, and output byte length. The source catalog preserves the original ABI report and compiler view-runtime evidence. The harness calls the original object functions directly; it does not recompile HIA source or substitute a HIA interpreter.

The fixed harness uses read-only input pages, writable output pages, inaccessible guard pages, and complete input/output canaries for permitted calls at three placements. Shape errors are actual wrapper calls using backed memory. Borrow refusals are the caller's checks before entry, including alias and permission refusals. They are not evidence that the original wrapper performs an alias check. Alias controls 1 and 2 use fixed offsets 64 and 65, even when repeated under three placement labels; they are not three distinct alias placements.

The composition is READ, then COMPARE planning. Only the slow route performs raw SUM followed by exact COMPARE. The independent integer reader checks every original emitted row and the complete fixture, including signed and unsigned boundaries, the low-32-bit product, strict comparison, raw negative sums, final positive clamping, and the ADD retry's preserved upper 32 bits. The finite observations do not establish live per-CPU consistency, synchronization, CAS, locks, or complete target-C equivalence for every overflowing intermediate.

## Corrected source qualification

The harness is the exact PCNV revision 91e972f9205dc07b801efa4ff737fc8797694e9e. Four private identifiers were renamed in 17 places; all numeric constants and every other byte are unchanged. The full relation is f1e5032ebe6a2e6691423cec4603d03c40998231. The independent reader remains d44303e18cab2825f6e8114bb13b15347cb743dc.

The collector binds the original whole-source review ed98ad472426c6589eb4b47d0cb5631f48318d8b to its original harness, catalog and contract, and the final narrow correction review 4ac968000a1ca6e7c6eba84a476dd5fb7044a637 to the corrected harness and exact 17-replacement inverse. The historical source review is not treated as evidence that the failed original harness built. The original failed build and all original streams remain in the separate local-evidence package.

## Derivation from the measured hweight workflow

The baseline source is 315f03a21e195a37068e34c516ddaf922032ee82 and the baseline workflow is cb3f1342a0cd0be95388dd0508bb49f4ed661d44. Four complete source-context patches and fourteen sequential workflow text steps reproduce the complete new files and invert to the complete originals. Twenty-two original complete definitions are unchanged. The archive and environment-scan definitions differ only in schema labels. In particular, the entire existing process runner, timeout and process-group cleanup, stream retention, file identity, ledger, archive and export mechanisms retain their original behavior.

The task-specific tail verifies the real object qualifications and the corrected source lineage, builds the ordinary C harness against the four original objects, runs that harness once, and uses the fixed pure-data reader. A static draft closure issue was fixed by allowing only the already-created empty `run/streams` directory. The two inactive earlier drafts remain history, with no execution attributed to them.

## Processes, environment and limits

The fixed container is `debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`. The original explicit Debian package versions, complete OS-file measurement, setup receipts, and final tool rereads are retained. The installed Z3 package is not executed in this campaign. The environment observations describe actual measured files; they do not assert that static ELF names prove actual dynamic-loader selection.

There are four intended direct processes: GCC version, GCC target, one C harness build, and one native harness invocation. The two metadata timeouts are 10 seconds each. Build and native timeouts remain 120 seconds, the collector deadline is 2400 seconds, and the workflow timeout is 45 minutes. The C flags remain `-std=c11 -m64 -O2 -fno-builtin -fno-lto -mno-popcnt -Wall -Wextra -Werror -fno-pie -no-pie -save-temps=obj -v -Wl,-z,noexecstack`.

There are zero HIA-compiler, solver, model, guest, kernel or provider invocations in this campaign. The four original objects are checked before use and again after the processes. New CI measurements and results remain null until the real run completes.

## Complete custody and budget

The catalog lists 35 exact runtime source paths totaling 720,646 bytes: 32 fixed sources, the corrected-source peer, and the collector/workflow. The successful raw archive contains 69 regular files:

| Group | Files |
|---|---:|
| Complete source copies | 35 |
| Original setup copies | 7 |
| Original objects | 4 |
| Native source, fixture, inventory, executable and C intermediates | 7 |
| Four complete stdout/stderr pairs | 8 |
| Environment before/after, dpkg raw and measured-toolchain receipt | 4 |
| Independent numerical receipt and complete checked rows | 2 |
| Original process ledger | 1 |
| Parent receipt | 1 |

The output root contains those 69 originals plus the gzip and manifest, or 71 files. The whole-task budget also includes the seven external setup files and 35 tracked checkout files, giving 113 charged physical paths. The 75 known copies account for 1,486,112 bytes; 38 future file sizes are unknown and remain guarded by the original 128 MiB total. Existing operating-system binaries and the Git object database are outside task payload; the source explicitly charges tracked checkout bytes and every task-created file.

The unchanged limits are 96 regular archive members, 64 MiB per member, 128 MiB across the charged task, and 24 MiB aggregate base64 characters in the log. The full gzip, archive manifest, original parent report and original numerical report are all planned before any FILE/PART publication. The full gzip preserves the native stdout, checked records, fixture and compiler intermediates. An excessive archive or log fails without increasing a limit or truncating an original. Actual partial files and failure records remain available.

## Separate local evidence

The corrected source already has a separate local campaign with original report ad742a45fa6a6f91a77dd2ba4c6e677d151757b5 and complete ready 9626873cd4479784cb4b50ce731815b9239b1074. It preserves an initial setup failure, the original MAX_INPUT compiler failure, and the corrected successful run. That environment used local Python 3.12.16 and separately measured GCC 14.2.0. Its result is not a substitute for the pending fixed-container CI result, and no local native process was repeated to construct this package.
