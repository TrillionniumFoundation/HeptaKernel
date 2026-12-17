# Exact original linker: archived bytes and dependency preflight

The exact historical linker is available: 1,861,256 bytes, Git blob `6d18c4bf72892c9c4b92ffa368da1353b696878a`, SHA-256 `d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b`. Its bytes were recovered from the existing 96-object evidence archive and compared with the original manifest, each original archive member and the custody record.

This delivery prepares a **read-only dependency preflight**. It does not run a new link, restore an active runtime, execute any emitted object, or establish completion of the 98-object graph. The checker and workflow are source candidates: Python AST, YAML and shell checks have not yet run, and the workflow has not been triggered.

## Archived input availability

The data-only archive inspection verified all five original graph archive parts, 229 logical file rows and 122 regular tar members. A separate inspection verified all three accounting archive parts, 207 logical rows and 95 regular members. The existing 96 complete object files and both actual accounting objects are recoverable with their original identities.

The accounting archive also retains exactly 43 original view-compiler files totalling 8,727,023 bytes, all 47 accounting source inputs, and all 101 original compile artifacts plus the original report. No compiler, object, model or project module was invoked during these archive inspections. Original report bytes were never rewritten.

Neither of these archives contains the linker's shared libraries or ELF interpreter. The exact linker contains this metadata:

| Requirement | Original value |
|---|---|
| ELF interpreter | /lib64/ld-linux-x86-64.so.2 |
| Direct libraries | libbfd-2.44-system.so; libctf.so.0; libjansson.so.4; libc.so.6 |
| CTF versions | LIBCTF_1.0 and LIBCTF_1.1 |
| Jansson version | libjansson.so.4 |
| Highest named GLIBC requirement | GLIBC_2.38 |
| RPATH / RUNPATH | Neither present |

The official [Ubuntu 24.04 image document at a fixed commit](https://github.com/actions/runner-images/blob/ab6736e9343b4ca60ed9b56f1b08e19b70508e2b/images/ubuntu/Ubuntu2404-Readme.md) describes image 20261129.29.1 with binutils 2.42-4ubuntu2.11. That document is not an observation of a newly allocated runner and does not establish availability of libbfd-2.44-system.so.

## A concrete candidate environment

The existing [completed job 154027210163](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49970473850/job/154027210163) records the Debian trixie-slim image digest sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 and installation of the binutils, BFD, CTF and SFrame packages at 2.44-3, plus libjansson4 at 2.14-2+b3. Its complete decoded UTF-8 log is preserved unchanged. It contains 437,638 JavaScript characters and 437,640 UTF-8 bytes.

The proposed workflow uses that fixed image and explicitly observed package versions. These would be newly installed dependencies, not recovered historical library bytes. The installed linker must still match all three exact original identity fields. Matching package names or versions does not bypass that gate.

The workflow is restricted to pushes on codex/hia-shared-vm-8180 and three exact preflight paths. It has contents:read permissions, a 15-minute limit, pinned checkout/upload actions, no retained checkout credentials, and no schedule, pull-request trigger or main-branch path. It records apt streams because package setup uses normal apt/dpkg and system tools.

## What the proposed checker does

The checker has only standard-library imports and no subprocess, project import, eval/exec, dynamic-library loader, compiler or subject call. It validates the fixed installed linker, statically reads program headers and dynamic/version tables, and follows a bounded set of canonical library paths. It rejects missing or conflicting candidates, unexpected RPATH/RUNPATH or search hooks, and hardware-capability alternatives needing separate qualification.

It checks SONAMEs and required version names against each candidate's definitions. It preserves complete linker, loader, library, package-database and source bytes in nonexecutable evidence files; recorded original modes remain metadata. It also captures the loader cache/configuration as data. All input bytes, recorded path resolutions, saved bytes and artifacts are reread before accepting the receipt. Failure processing first removes any not-finally-verified success receipt.

The intended successful status is STATIC_DEPENDENCY_PREFLIGHT_PASS_LINK_NOT_RUN. This means the static canonical-candidate checks passed. It does not mean that the real dynamic loader selected those files, resolved every symbol, or successfully launched ld. The checker does not implement the complete glibc cache/search algorithm.

The workflow prepares exactly one checker invocation, preserves parent argv, stdout, stderr and exit, checks clean source HEAD against GITHUB_SHA before and after, and exports selected raw receipts through bounded base64 log chunks. All copied library bytes remain in the uploaded artifact. No JSON report is parsed and rewritten for that export.

## Remaining boundary

Only root may review and trigger this candidate. A successful preflight would still be separate from any later authorized static link. There is currently no actual 98-object output report or linked image to qualify, and the prepared saved-output reviewer retains unbound actual-result identities.

No linker, ldd, loader, compiler, HIA/source model, provider, emitted object or guest was run while preparing this package. No branch ref was moved. Full Linux acceptance remains HOLD.
