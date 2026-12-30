# Complete runtime104 and saved cold-memory pipeline evidence

This batch is an incremental evidence capsule. It requires the complete
runtime103 capsule published at commit
879c6517cf27806cf561b72135722c1392ec5873, at
validation/native-disk-init-paging-config-runtime-v1-20261230/qualified-full24-r1.
The dependency is fixed by its complete index, concatenated archive and member
manifest identities in capsule.json. The reader does not select a different
base or infer one from whatever happens to be in a local directory.

The original runtime104 producer completed all 24 actual guest boots and 696
syscall entries/returns. Its original independent aggregate admitted the same
24 saved cases. The complete original pipeline therefore records 48 guest
boots: 24 runtime103 boots already published in the base capsule and 24
runtime104 boots in this increment. The later whole-pipeline saved verification
rechecked both candidates and started zero new guests. None of these counts is
increased by packaging, archive verification or restoration.

The 22 successful memory-commit observations are observed state outcomes.
Internal memory-commit and paging-configuration calls were not directly traced.
The runtime104 build retains 104 native objects, the original 65,536-byte boot
stack allocation and its bound 64,912-byte requirement. The original controlled
binding/data refusals, complete guest matrix and independent aggregate remain
unchanged. Full Linux acceptance remains HOLD, and this batch does not install
a default runtime.

## Contents and scope

The delta contains the completed runtime104 builder, producer and independent
aggregate trees; the memory-commit component and saved component receipt; the
complete saved pipeline verification tree; the completed pipeline's retained
source copies; and exact completed pipeline/controller reports and logs. It
contains current source inputs absent from the fixed base. Inherited source
bytes and modes are checked against that base and are not copied into the new
payload.

The base retains the original runtime101/102 ancestors, full runtime103 evidence,
the 13-profile compiler restoration, paging component, qualified QEMU and
compiler/QEMU restoration capsules. The saved pipeline's additional runtime103
aggregate has its own output paths and retained observations. It starts no new
guest and does not replace the already published runtime103 execution evidence.

qualification.json binds the actual completed original reports, image
identities, original durable job terminal record, saved aggregates and exact
counts. source-closure.json records dedicated source inventories and which
files are inherited. Historical role-specific identities are not flattened into
a single current-file map. members.json.gz identifies every new archive member
by name, mode, size and SHA256. capsule.json identifies ordered parts, the full
compressed/uncompressed stream, manifest and exact fixed base.
readback.json records joint complete archive admission and unchanged captured
files and sources. The packaging driver and both readers are retained as source.

The top pipeline and controller were packaged only after their original durable
job succeeded, with complete/durable logs and no timeout or retry. No changing
execution report, Git metadata, credential data or unrelated task tree is
included. Packaging executes no original semantic verifier, compiler, native
subject or guest. Publication status is established by a separate Git receipt.

## Joint byte, name and mode verification

Place the complete base capsule and this complete delta in two directories. Run:

~~~sh
LC_ALL=C LANG=C /usr/bin/python3 -I -S -B capsule_union_readback.py \
  --base-capsule /absolute/path/to/qualified-full24-r1 \
  --capsule "$PWD"
~~~

The new utility first checks the exact retained capsule_readback_v1.py identity
before importing it. It admits the fixed base and delta, reads every part and
every archive member, checks both complete compressed and uncompressed streams,
and compares the merged inventories. It rejects inherited file duplication or
replacement, even when the duplicated bytes would be identical. Only unchanged
directories may appear in both capsules.

Member paths, file types, modes, directory parents and byte totals are checked
before restoration. Links, special files, duplicate members, unsafe names,
unlisted members and changed parts are refused. No archive pathname is passed
to a generic extraction function. Published parts are at most 8,388,480 bytes;
the unpartitioned gzip remains in task storage and is not a Git object.

The small reader fixture can be run independently:

~~~sh
LC_ALL=C LANG=C /usr/bin/python3 -I -S -B test_capsule_union_readback.py
~~~

It uses temporary miniature archives, including explicit refusal controls.
Its test-only dependency substitution is confined to that test interpreter;
the production reader has no alternate-base switch.

## Restore into a fresh root

Add --extract-to /absolute/absent/destination to the joint-verification command
to perform optional restoration. The destination's parent must exist and be
canonical; the destination itself must be absent. The reader fully admits both
archives before creating it. It writes each admitted regular file once with
exclusive creation, keeps directories private during restoration, then verifies
the entire resulting byte/name/mode inventory before and after applying final
directory modes. It refuses an existing destination and never overlays the base
or a live campaign. A partial restoration failure is retained for inspection.

Archive member payload/ maps to that destination. Bytes and POSIX permission
modes are preserved. File ownership, timestamps and hard-link topology are not
preserved. This is not a complete operating-system image.

Original reports retain their exact absolute paths rooted at:

/home/qian-qi/heptakernel-0095-work

Restoring elsewhere supports byte inspection; it does not rewrite historical
semantic evidence. To replay the original semantic gates, use a fresh isolated
host/filesystem where the original absolute root is absent, restore the union
there, and provide the exact external host-tool identities required by the
captured reports. The source snapshot remains
450a7dafa9d8e6957291b7597082ba612afea89d. The archived Python/GNU/e2fs provenance
must be satisfied, including the original sealed-memfd capability. Compiler and
QEMU trees and their restoration inputs are included through the fixed base,
but a replacement system Python or changed host tool does not satisfy the
original identity gates.

The original saved semantic verification entry is:

~~~sh
LC_ALL=C LANG=C /usr/bin/python3 -I -S -B \
  /home/qian-qi/heptakernel-0095-work/HeptaKernel/tools/qualify_hia_cold_memory_runtime_v1.py \
  --verify-only /home/qian-qi/heptakernel-0095-work/cold-memory-v1/report.json \
  --verification-output /home/qian-qi/heptakernel-0095-work/cold-memory-historical-replay-r2
~~~

Its output must be a fresh directory. It retains the original recursive
verification deadlines and original complete aggregate gates, and can take
substantial time. The historical controller is retained as provenance; it is
not the replay entry and refuses already-existing original outputs. Archive
admission alone is not a substitute for this semantic verification or evidence
that a current default entry has been upgraded.

