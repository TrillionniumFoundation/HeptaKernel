# Owned getrusage component CI v1

The opt-in Make fragment and Actions workflow run the complete retained
owned-copyout and owned-frame component campaigns from one exact repository
commit. Both native source closures remain unchanged: 175 inputs for copyout
and 185 for the captured-frame frontend. The 191 CI identities include their
union, the original Core bootstrap, this workflow, the Make fragment, the
source/results checker, its contract and this document.

## Execution order

The workflow checks both deterministic source authors and captures every
selected Git blob, complete source size and SHA256 before compiling. It
reproduces the original locked Core, kernel, views, subviews, disjoint and
User-view producers. The Core and kernel checkouts and both Actions retain
the exact commits used by the existing component workflows. Ambient
`HEPTA_HIA_` producer overrides are refused.

Both six-object production graphs are compiled with complete source, object,
metadata, relocation and exported-stack checks. They are never loaded as
privileged production libraries on the host. The ordinary terminal-double
campaigns then execute 129 copyout entries across 127 cases and 128 frame
entries across 125 cases. Four saved replays and the result checker require
the exact completed reports and 257 total host entries. Replays add no new
subject entries. All source inputs must remain equal to the selected commit.

The retained terminal-double routes are nested inside those 257 entries.
They do not establish real privileged copy or guest execution. The workflow
keeps the 65,536-byte standalone HOLD and separate source-declared 262,144-byte
component profile. The expected requirements remain 72,880 and 80,656 bytes.
Default routing, actual integrated caller/image, live accounting and full
Linux acceptance remain open.

## Local invocation

Use a fresh output directory and the six already qualified producer roots.
`SUBVIEWS_COMPILER_DIR` is needed while building the User-view producer;
the two component builders consume its completed qualification directory.

```sh
make -f tools/task_getrusage_owned_v1.mk owned-all \
  PYTHON=python3 \
  CORE_COMPILER=/qualified/core/native-compiler \
  VIEWS_COMPILER_DIR=/qualified/views \
  DISJOINT_COMPILER_DIR=/qualified/disjoint \
  USER_VIEWS_COMPILER_DIR=/qualified/user-views \
  KERNEL_COMPILER_DIR=/qualified/kernel \
  GETRUSAGE_OWNED_ROOT=build/getrusage-owned-v1
```

The source-receipt target requires these CI files to be committed. A local
pre-commit inspection can use `check_task_getrusage_owned_ci_v1.py
--static-only`; its status explicitly carries no exact-commit or native
execution claim. A normal CI source check also requires HEAD to equal the
Actions `GITHUB_SHA`.

Artifact upload runs even after failure and retains the complete component
outputs, source receipt and six compiler qualification directories for 14
days. Partial or interrupted reports remain failures. A static workflow
review is separate from a successful Actions run; no remote execution is
inferred from adding these files.
