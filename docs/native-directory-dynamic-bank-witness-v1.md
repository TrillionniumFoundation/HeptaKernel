# Versioned dynamic bank witness / transition relation v1

The initial physical directory route and 327-page lease remain unchanged.
The six root-table pages alone do not protect an anonymous PTE bank: the
root user-PD parent word 2049 may point to a separate 4096-byte table in
the current protected domain context. A future physical publisher must
bind both domains' current configurations, generation, active bank and
all 512 bank words, not just the one parent pointer.

This **ordinary read-only** component defines that relation without
pretending to perform physical publication or lease epoch transfer.

## Exact packet

All roots are preallocated ordinary views, not dereferenced physical
pointers. Packet size is 352896 bytes.

| Offset | Bytes | Contents |
| ---: | ---: | --- |
| 0 | 128 | HKDBW001, version, size, held token, slot; both context addresses and bank-reference addresses; both generations and active bank numbers; zero tail |
| 128 | 128 | Original lease configuration |
| 256 | 256 | Original lease state, including exact configuration snapshot |
| 512, 576 | 64 each | Both exact cached paging configurations |
| 640, 123520 | 122880 each | Both complete current domain contexts |
| 246400, 270976 | 24576 each | Both current actual-root table snapshots |
| 295552, 320128 | 24576 each | Both complete protected root reference snapshots |
| 344704, 348800 | 4096 each | Both complete active-bank reference snapshots |

The HIA exports are:
* native_directory_dynamic_bank_context_check_v1(packet, slot) invokes the
  unchanged original ordinary VM-state provider on the exact disjoint cached
  paging config and complete context.
* native_directory_dynamic_bank_witness_v1(packet) checks packet geometry,
  original lease/state/snapshot identity and serialized held token owner,
  both current context generation/bank selectors, both root and active-bank
  references, original parent links, all workspace leaves/guards/retired
  aliases, and full permitted monotone hardware A/D relation.
* native_directory_dynamic_bank_transition_v1(before, after) checks both
  witnesses and the selected generation+1 / opposite-bank transition. Both
  packets retain the **same held token** and original lease state/config.
  Only selected root reference word 2049 may change. The other complete
  context, both cached configurations, selected immutable domain/opaque
  directory suffix, untouched root reference words and other bank reference
  remain exact. Actual root snapshots and the old active bank may gain,
  but not discard, permitted A/D bits.

A caller must perform the separate original VM-state context checks for
both contexts on each immutable packet before using the witness/transition.
A matching forged bank and its reference alone does not prove owner
admission. The separate call is explicit, not an implicit unproved
provider invocation from the witness. The caller must additionally bind
the actual original authorized VM request/proposal/validation, zero
obligations, protected storage and actual CR3. These ordinary packet bytes
prove none of those privileged facts.

## Actual native verification

The original lease/retirement helper bodies are pinned and reused. Two
real compiler processes yield identical new 56648-byte ET_REL objects.
The original four ordinary owner/paging/VM/planner objects are retained;
the actual original cap24 gate admits the resulting five objects, 18 ABI
records and six relocation sites. All complete linked texts and actual
loaded text are checked; all 13 exports pass the original 65536-byte stack
policy. Required bytes of the three new entries are 53392 (context check),
37168 (witness), 40240 (transition). The entire graph's maximum is 59104.

The initial contexts are real physical QMP snapshots from the previously
qualified directory route, not synthetic legacy owner credentials.
For each domain the existing qualified native mmap v2 performs real
prepare and validate on the actual current domain context/config, each
admitting two allocation rows. The complete private proposal matches the
independent original VM model. The candidate context contained in the
proposal is still staged; an independently formed postpublication
projection copies that candidate owner's staged bytes into live positions
and constructs the exact generation-two state for subsequent ordinary
checking. The candidate parent and bank reference bytes are proposed
ordinary inputs, never actual physical observations. Slot zero's old held
token comes from an actual guest observation; slot one's token encoding
is an explicitly serialized ordinary test, not an additional actual lease.

Final campaign: 2085 actual witness calls, 11 actual transition calls,
14 actual context admission calls, four actual original-tool native
proposal/validation calls. Each result is compared with an independent
byte relation and all guarded complete inputs are preserved. Both domain
transitions pass, including legal actual-table/bank A/D additions.
All 2048 individual reference-bank word mutations (two 512-word banks
across two domain transitions) are refused. Additional controls reject
wrong configuration, held token, root pointer, generation/bank mismatch,
guards, unrelated reference/opaque mutations, illegal parent/reference
transition and A/D loss. A forged active bank with matching forged bank
reference fails the separate real native VM-state admission.

No actual physical guest, dynamic bank PTE store, physical zero,
owner publication, bank-reference update or lease epoch CAS is credited
to this campaign. Those require a protected versioned coordinator and
the actual one-store absent-to-candidate/replace terminal. The old initial
lease is not reset or implicitly unlocked. Full Linux acceptance remains HOLD.
