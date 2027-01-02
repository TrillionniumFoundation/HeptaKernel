# Prepared VM frame: retained native host observations

The public `native_disk_init_vm_frame` entry has a completed native host
campaign over the 49-object prepared component. Its independent Python byte
model predicts the complete frame, user and system roots for routes that do
not publish page-table changes or zero physical memory. The saved reader
reconstructs those predictions from the inputs and checks every observed
byte. It does not execute the subject library when verifying a saved report.

## Observed coverage

| Observation | Recorded result |
| --- | --- |
| Independent calls in the ordinary child | 118 |
| Calls retaining the same live allocation across a history | 14 |
| Calls with roots against their leading or trailing guard boundary | 20 |
| Invalid-length calls with all roots inaccessible | 6 |
| Total public native frame calls | 158 |
| Complete bytes compared across resident calls | 13,098,752 |
| Original native objects in the linked component | 49 |
| Deliberate blocked terminal probes, counted separately | 2 |
| Privileged instructions, physical operations and guest boots | 0 |

The three resident roots contain 160, 4,096 and 81,920 bytes. All 152 resident
calls compare their complete 86,176-byte result, including fields that should
remain unchanged. The six inaccessible shape cases are checked without a
root read and contribute zero compared bytes.

The independent model covers frame validation, stopped-process rejection,
configuration and ownership rejection, empty or refused anonymous-memory
operations, `brk` queries and admission refusals, and the existing VFS
fallback. Retained histories include state changes in the VFS and repeated
calls through the same frame/user/system addresses. A truncated 64-bit VM
error, a modified staged heap book and a changed retained user-root address
are three separately retained reader controls; each is rejected.

## Original terminal bytes and execution boundary

The component contains the original physical publication and zeroing
providers. Their object pages were retained byte for byte and made
nonexecutable for this host campaign. The saved record binds their actual
mapping intervals, complete loaded `.text`, original object digests and the
same sealed linked ELF. Two separate probe children terminated with signal
11 on attempted terminal entry. Each recorded zero subject calls. They are
not successful VM transactions or part of the 158 frame calls.

The three functional children exited with code 0. Their recorded mappings
kept both terminal ranges nonexecutable through the campaign. No fixture
library supplied a terminal result. The evidence does not cover successful
heap growth, successful anonymous page publication, physical zeroing or the
later 120-object runtime. In particular, it does not repair or validate the
old publisher's assumption about the production copy window; the prepared
publisher derivative and real guest campaigns have separate records.

## Reading the existing evidence

`validation/prepared-shared-vm-frame-host-v1-20270101` retains the completed
R2 report, all three compressed complete-root traces, five child receipts,
stdout/stderr, source snapshots and the three reader controls. It also
preserves the earlier R1 failure: that attempt stopped before a frame call
because the Python build lacked the named `fcntl.F_ADD_SEALS` constant.
R2 uses the repository's existing seal constants.

The capsule depends explicitly on the already published
`validation/prepared-shared-vm-component-v1-20270101` capsule. Its manifest
binds that dependency by archive digest. The two capsules together retain
the original component, toolchain and build receipts; the host capsule does
not duplicate that larger dependency closure.

With the recorded original inputs present, saved verification is:

```sh
make verify-prepared-shared-vm-frame-host \
  PREPARED_SHARED_VM_HOST_REPORT=/tmp/heptakernel-c60-frame-host-r2/report.json
```

That target only rereads the existing reports, source bytes, native object
and ELF metadata, stack evidence and observation traces. It launches no
native subject and performs no executable-memory or signal probe. Archive
integrity verification is available without reconstructing original paths;
the capsule README gives the command.

The active default runtime remains unchanged. The report carries
`actual_runtime_graph=false`, `default_runtime_adopted=false` and
`full_linux_acceptance=HOLD`.
