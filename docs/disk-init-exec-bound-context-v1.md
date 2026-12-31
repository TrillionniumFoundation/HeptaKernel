# Complete private exec binding admission

The read-only HIA entry extends the canonical live-context boundary with complete checks of the private packet, six-frame lease and binder output. The existing live-context module remains the single provider of the PMM-substituted context comparison and its status semantics.

## Interface and canonical dependency

native_disk_init_exec_bound_context_v1(caller_status:u64, context:readbuf[122880], workspace:readbuf[522800]) -> u64 uses five machine argument words and effects read,trap. It has one ordinary import, native_disk_init_exec_live_context_v1, with the same parameters and result.

The canonical provider is called exactly once with the complete current caller status and the same context/workspace roots. Every nonzero provider return is returned unchanged before additional checks. Exact-shape refusal, full-width negative status forwarding, unexpected-positive -EPROTO, non-private -EBUSY and stale-context -EAGAIN therefore retain the canonical contract.

The fixed provider source is src/disk_init_exec_live_context_v1.hepta, SHA-256 a2813a1dec9dc2f52b0cc5382f12866d35d5b3efb8738e09f29374891c36112e. Its ABI source is pinned as well. No duplicate public context-freshness entry is added.

## Complete additional binding

After the current canonical call returns zero, ten original read-only binder helpers, retained by exact inverse private renaming, check the private lease and full packet. These preserve the original canonicalization, complete packet/recompute bindings, before/after context preservation, return-frame and NONBLOCK checks.

The additional binder check covers:

- every word of the 256-byte binder header, including current status, geometry and packet identities;
- all six records, their physical addresses, packet source offsets and private page destinations;
- every byte of all six private page payloads and all binder padding;
- the full copied before/after PMM observations against the same authoritative lease;
- the packet's original PMM snapshot against the complete lease before-metadata;
- the exact current observation record and both retired capture READY words.

These operations add no mutable descriptors or writes. Invalid remaining lease geometry returns -EINVAL. An invalid additional packet, binding or observation returns -EIO. Every return preserves both roots and ends all internal loans.

## Current context invariant

The canonical provider compares all 122880 live context bytes:

| Live interval | Required workspace value |
| --- | --- |
| [0,4096) | Same bytes in the packet before-context |
| [4096,8192) | Sole authoritative lease after-metadata [16384,20480) |
| [8192,122880) | Same bytes in the packet before-context |

The packet before/after contexts predate reservation. Copying the complete old after-context over the live context would discard the new allocation. Future context publication must use its admitted FD/OFD, pin and NONBLOCK fragments while retaining allocator ownership.

The context, workspace and scalar must come from the same actual current pathname prepare/reserve/bind call. Exactly one authoritative six-frame PRIVATE_READY lease must remain under continuous exclusive, nonreentrant ownership. Resident, stable, disjoint roots and exclusion of other CPU/DMA writers remain caller obligations. Copies of receipt bytes have no independent authority.

The original owner replay and handoff remain required before terminal ownership. This read-only observation does not authenticate copied leases, settle ownership, create shadow tables, materialize physical pages, publish hardware or retire an old image. The separate eight-frame data/shadow contract is not accepted by this six-frame v1 interface.

## Actual source and compilation checkpoint

The reproducible author emits 58965 bytes, SHA-256 e1c63949ef473fdfad9e17526148af73bdd2c5e091800e862f0811922c24e50e: 13 functions, ten exact inverse helpers and one ordinary import. All authored source blocks are reachable.

Four actual calls to the original selected disjoint compiler produced two identical objects for each module:

| Role | Object bytes | SHA-256 |
| --- | ---: | --- |
| Complete bound gate | 49280 | c4c276322ae501658cdd35ec6ba96e1e89f73287deb08e032a985170befb6de6 |
| Unchanged canonical live-context provider | 15688 | 8d48b793b993a19fb5c97cc954bb4ba899dc0a493d7c3a5520630367ebf3569d |

All four calls returned zero with empty stderr. The canonical object exactly matches the independently published canonical object identity. Complete input, argv, environment, streams, exits and compiler bytes are retained.

The source/data smoke first executes the actual caller, owner, original PMM and binder through source interpretation, with the existing explicit privileged-prepare boundary model. That fixture uses eight original PMM calls. The new gate then interprets both actual HIA modules on the same current allocation: exactly one canonical call, 122880 live context bytes read, zero gate PMM calls, zero writes and no remaining loans. The composed gate executed 16145690 interpreted instructions.

The full source/data suite passed 55 cases: 51 fixed-source cases and four expected-failure source controls. Each fixed case calls the canonical provider exactly once. The controls detect skipped canonical freshness, use of the old PMM snapshot, bypass of the current canonical status and skipped bound-plan validation. All cases preserve both roots and end every loan. The fixture interprets the actual pathname caller, owner, original PMM and binder; only its privileged prepare boundary remains an explicit model.

The capsule at validation/exec-bound-context-source-v1-20261231 contains all complete input sources, compiler bytes, four compiler invocations, 55 case roots/traces and eight authoritative host process observations. It also retains the earlier unpublished duplicate-context prototype as separately labelled history: its two compiles and 55 cases are not counted as current qualification. The canonical import remains the only public composition.

The complete archive is 974972 bytes, SHA-256 d708f6802580f3b040c0224411466b6fa3020fd0290a506b0b83c23d92beec48. It has 794 regular members containing 179845392 bytes. Complete XZ/tar ending checks and an actual replay through the unchanged original strict restorer verified every member's bytes and mode. Original filesystem modes are retained in the ledger; evidence copies are normalized separately.

Independent two-object linkage and stack evidence are published separately without inheriting another graph's bounds. These checks execute no generated subject or guest. Default runtime adoption and full Linux acceptance remain unqualified.
