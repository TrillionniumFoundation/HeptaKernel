# Ordinary domain context and paging bootstrap

`native_default_task_domain_bootstrap_v1` constructs a complete private domain
context and initial page-table image through the existing owner, paging and
VM providers. HIA sequences their actual calls and records distinct full-width
results before publishing READY; a caller no longer needs to fabricate these
initialized records in an observer.

The formal native graph and complete ordinary-buffer behavior passed on
2026-12-22. This component does not activate tables or grant physical frames.
A real boot caller must supply a domain from the complete validated pair,
bind serialized addresses to actual allocations, and establish exclusive
access and cross-task exclusions. Default runtime 101 and full Linux HOLD
remain unchanged.

## Interface and storage

The entry takes `config:readbuf` (64 bytes), `domain:readbuf` (16,384 bytes)
and `bundle:mutbuf` (163,840 bytes), exactly six machine argument words.
The result is an untruncated `u64` status.

| Bundle region | Offset | Bytes |
| --- | ---: | ---: |
| Complete process context | 0 | 122,880 |
| Live owner within context | 4,096 | 4,640 |
| Immutable domain within context | 40,960 | 16,384 |
| Six tables and original receipt | 122,880 | 24,704 |
| Bootstrap result record | 147,584 | 128 |
| Reserved padding | 147,712 | 3,840 |
| Two private copy pages | 151,552 | 8,192 |
| Private guard page | 159,744 | 4,096 |

The original paging config retains its field order: version, resident start
and end, image base, copy base, guard base, context base, and slot. The new
coordinator checks the exact relative resource offsets above. The complete
bundle fits inside a page-aligned resident interval with the original upper
limit `0x5df000`. Addition cannot wrap, slot is 0 or 1, and it equals the
domain slot. These integer checks do not authenticate native pointers.

## Admission and provider order

Before its first write, the entry checks all exact lengths, configuration
and complete bundle extent, slot equality, and every fresh bundle byte.
Shape/config errors return `-22`, slot mismatch `-95`, and any nonzero
bundle byte `-16`, each represented as the complete original `u64`.
Extra allocated host-test backing outside the declared views stays unchanged.

After preflight it initializes its receipt with `-115` sentinels, then:

1. Calls the complete selected `native_default_task_domain_owner_init` on
   the external domain and the exact 4,640-byte live-owner slice.
2. Copies all 16,384 domain bytes into context offset 40,960.
3. Calls original `native_default_task_domain_paging_init` with the exact
   config, 65,600-byte context prefix and 24,704-byte image.
4. Calls original `native_default_task_domain_paging_check` on those roots.
5. Calls original `native_default_task_domain_vm_state_init` with the config,
   image and complete 122,880-byte context.
6. Calls original `native_default_task_domain_vm_state_check`.

Each sibling loan ends before parent-root use. Provider refusals preserve
actual private partial effects, mark FAILED and return the full original
status. Both READY and FAILED buffers refuse repeated initialization; no
implicit clear, retry or rollback occurs.

The 128-byte `DBBOOT01` version-1 record contains size, phase, five provider
returns, final return, slot, four resource bases and resident end. Phases 1–5
describe progress, 6 is READY and 7 is FAILED. Final zero is written before
READY. This is ordinary exclusive-caller publication, not atomic hardware
ownership. Context `[65600,122880)`, copy/guard pages and padding remain zero.
Old `HKUSR001` and singleton context storage are not reinterpreted or written.

## Explicit owner v2 and fixed stack

The original paging and VM-state objects are retained byte for byte from a
fresh strict three-object VM build. The composition explicitly selects the
existing owner v2, whose public contracts equal v1. Its original source
checker reverses two helper splits to the complete old owner, retains 30
unchanged bodies, and preserves every original check. The original v1 source,
object and reference results remain preserved. The v1 provider contract is
not reissued as evidence for the new composition.

Actual failed preflights remain in the evidence:

| Complete graph | Required stack | Result |
| --- | ---: | --- |
| Original VM reference before the new caller | 65,104 | PASS |
| Initial caller with original owner v1 | 72,688 | Refused |
| Initial caller with explicit owner v2 | 65,920 | Refused |
| Final caller with explicit owner v2 | 65,248 | PASS |

Only the new caller's read-only preflight was moved into a helper that
finishes before provider execution. Existing VM, paging and owner sources
remain unchanged. All nine complete export graphs were measured with the
original formula `3 * (8 + transitive frame bound) + 4096 <= 65536`.
Capacity, multiplier, reserve and stack checker are unchanged. The standalone
margin is 288 bytes; a real boot composition must measure added frames.

## Native and ordinary-buffer evidence

The formal graph has four complete objects, 17 ABI records, nine external
`rel32` sites and nine exports. The new caller was compiled twice with an
empty PATH, then admitted by the unchanged native gate. The VM/paging and
owner v2 objects were copied from successful strict references and compared
completely. The image binds all object bytes after only declared relocations,
complete metadata, exact exports and every canonical NOP between objects.
All text is checked for privileged transitions, then compared in loaded
memory before and after the host campaign.

| Host evidence | Actual result |
| --- | ---: |
| Complete native top-level calls | 446 |
| Accepted initializations | 31 |
| Refused calls | 415 |
| Fully retired allocation lifetimes | 410 |
| Calls reusing the same three allocations | 36 |
| Full payload bytes compared before/after | 160,859,712 |
| Complete guard bytes compared | 342,528 |

The cases cover 48 initialization/repeat/precedence calls across eight boot
record models and both domains; 60 full-width configuration variations;
92 nonzero bytes spanning every bundle page and each region boundary;
206 domain mutations; four failed-state retries; 18 fully backed shape
changes; four combined-error precedence cases; and 14 boundary layouts.

The independent model constructs expected owner state, canonical tables and
VM headers using the existing separately authored models. It does not read
or interpret HIA. Attempts, actual returns and retirements retain every
complete guarded root. Saved-only replay checks strict EOF, same-allocation
history, declared fixture writes and every compared byte. Internal provider
counts are source/model attribution, not an instruction trace. No guest,
physical page access or privileged provider executes in this campaign.

## Reproduction

The new Make fragment supplies `default-task-domain-bootstrap-v1-source`,
`-native`, `-host`, `-verify` and `-all`. The aggregate invokes dependent steps
sequentially even with `-j`. Set `DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_VM_REPORT`
to a complete original VM native report and
`DEFAULT_TASK_DOMAIN_BOOTSTRAP_V1_OWNER_REPORT` to a complete owner v2 native
report. Output directories must be fresh. The `-verify` target only reads
saved reports and adds zero compiler, subject or guest calls.

The validation capsule retains native references, both failed compositions,
both caller source preflights, formal native/host outputs, commands and
independent review. Original absolute report paths and tool identities remain
unchanged. The exact recovered core/disjoint compiler capsule is included;
the identified host Python and binutils installations are external runtime
prerequisites. The current native and host source inventories are frozen.

## Next physical consumer

The real boot consumer should use a genuine validated pair, place two
disjoint bundles in the admitted resident arena and bind each configuration
to its actual root. It must retain the singleton claim until old live
ownership is explicitly retired. Ordinary initialization does not authorize
overwriting its six physical pages, selecting a CR3 or entering a task.
Physical zero/fill, alias retirement, both live roots and the complete
boot/fault/syscall/IRQ proofs remain integration work.

READY covers the new domain owner, paging image and VM metadata only. The VFS
tail is still uninitialized. The original User-view/PMM consumers require the
legacy layout and cannot be treated as compatible with this `HKDDOM01`
context without separately versioned consumer work.
