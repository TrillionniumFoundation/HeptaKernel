# Current capture output to private exec preparation, version 1

This ordinary HIA adapter consumes the output of an actual owned-vector capture call and invokes the separately named compact ordinary private preparation owner. Pathname resolution and ELF candidate selection remain caller-supplied. The adapter constructs a private request and packet; it does not publish an executable, write physical pages, change address spaces, run a guest, or adopt a default runtime.

## Interface and ownership

`native_disk_init_exec_capture_prepare_v1(capture_status: u64, binding: readbuf, packet: mutbuf) -> u64`

The interface uses five machine argument words. The read-only binding is exactly 131848 bytes and the exclusively writable packet is exactly 390704 bytes. Their allocations must be disjoint, and the caller must hold stable ownership throughout the call.

| Binding offset | Bytes | Meaning |
| --- | ---: | --- |
| 0 | 160 | Complete raw frame used by the actual capture call |
| 160 | 122880 | Current ordinary preparation context |
| 123040 | 8768 | Complete output work buffer from that capture call |
| 131808 | 32 | Expected exec epoch, candidate inode, candidate inode epoch, reserved zero |
| 131840 | 8 | Full generation word from owners offset 272 of the same capture call |

The capture-status scalar must be the current full-width return value. The final generation word must come from the same immutable owner snapshot used by that call. These are caller ownership and association preconditions. A self-consistent replacement of every supplied field is not authenticated against external memory by this adapter.

The packet ABI is the unchanged private preparation packet. Its complete 13184-byte input is constructed from constants, the selected identity, fresh canonical context, and the actual captured argv/envp pointers and entire 4096-byte window. Canonical state is copied from context; old packet input bytes are never trusted.

## Admission and error ordering

Exact root shapes are checked first. A shape error returns EINVAL and preserves every packet byte. With exact shapes, the current capture status is checked before any capture READY/header consumption. A negative full-width status is propagated and a positive nonzero status maps to EIO. This refusal preserves every packet byte, including an old packet READY.

Once current capture status is zero, the adapter clears packet READY before validating the captured output. Any later refusal leaves READY zero. A consumer must require the current adapter return value to equal zero before using READY or any packet content. Observing READY alone does not establish a successful current operation.

The capture header checks the magic, version, raw and output lengths, normalized internal syscall number, window offset, flags, canonical counts/offsets, transfer count, and full-width generation association. Raw RAX classification follows the existing low-32-bit syscall convention, while all 160 raw bytes must match the capture's saved frame. The 32 padding bytes between the saved frame and window must be zero.

## Full captured-window binding

The original full-width argv and envp pointers determine whether a captured pointer table exists. The canonical tables begin at 0x600000, contain the declared number of entries, and have their required zero terminators. Each pointer is checked at full width. Strings are checked in capture traversal order, contiguous from the top of the 4096-byte window downward, with exactly the expected terminal NUL and no earlier NUL. The entire gap between tables and strings must be zero. Pointer arithmetic is bounded before indexing or scanning.

The computed table length, string length, tail, vector nullness, and transfer count must match the header. The transfer count is one initial ownership check plus two calls per string and one vector terminator call per non-null vector. Every byte of the window is either checked as a table, checked as a string, or checked as zero padding.

All 4096 actual window bytes are copied unchanged into the private input. The adapter does not claim that a different internally valid string value can be detected without a trusted association with the actual capture call. The campaign preserves that association using actual returned buffers and complete owner/page observations.

## Actual HIA composition

The sole imported provider is `native_disk_init_exec_commit_prepare_compact_v1`. This ordinary source-level derivation retains all 22 original prepare helper bodies and all eleven downstream objects. The adapter calls it through actual HIA with raw and context subviews of the immutable binding.

The provider's current return is checked first. Any nonzero result clears READY; negative statuses are propagated at full width and unexpected positive statuses map to EIO. Only a zero result permits inspection of the private READY/header.

Success then requires the complete header, all provider status words, final stage, complete raw/context snapshots, whole private request, selected identities, both recomputed plans, canonical changes, private frame, and NONBLOCK state to satisfy the retained ordinary binding checks. The output packet's prepared window and pointers must exactly match the supplied captured window and header.

## Stack and evidence boundaries

The first adapter with the original prepare provider was rejected at 67456 bytes under the unchanged 65536-byte policy. A minimal forwarding-only HIA diagnostic was also rejected at 66832 bytes. Those sources, actual artifacts, and failures are retained.

The independently named compact owner reduced the complete thirteen-object path to a 64624-byte policy budget in the preceding static diagnostic. The finalized source is built and measured again under the same gate. Individual component proofs never substitute for the complete adapter-to-provider call graph. This remains an ordinary host-entry proof; a production syscall integration would require its own complete stack proof.

Qualification first compares all 89 original guarded preparation observations against actual compact-owner calls, including provider variants and deliberately wrong controls. It then uses actual HIA capture with the existing explicit C transport double for composition positives, current-error/stale-READY refusal, full binding mutations, provider failures, guard preservation, and recovery. The real privileged transport success graph is never loaded or called. Saved replay validates preserved bytes and source/object/library identities without repeating target-native calls. It labels reused frozen Python provider models as same-original-oracle.

`default_runtime_adopted` and `runtime_qualified` remain false. Full Linux acceptance remains HOLD.
