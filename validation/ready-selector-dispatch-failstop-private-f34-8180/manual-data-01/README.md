# dispatch_failstop private f34: complete conditional manual relation

## Result

The exact current 737-byte f34 body has a complete finite manual relation to its four source blocks, conditional on normal RDMSR and separate f32/f33 normal-return and frame-preservation contracts. The result of each opaque call remains a full u64.

Let r be the f32 result, and let a be the f33 result only on paths that call f33:

| Condition | f33 call | Normal f34 result |
| --- | --- | --- |
| r is neither 0 nor 64 | Absent | r |
| r is 0 or 64, and a is zero | Present | r |
| r is 0 or 64, and a is nonzero | Present | 71 |

Each normal path writes that result once through f34's output pointer, then returns. This is a conditional manual source/byte argument, not an observed execution or a mechanized semantics proof.

## Exact saved bytes and source

The existing current dispatch_failstop object is 69,192 bytes, content Git beeeb17d391aac24371acab15c516d00fd8d48aa, SHA256 954db350a8311ec76817345e75001649ba39be9c6b6ab7b8c4483c8982dbd1ff. Its complete Base64 remains in whole-saved-object-data.json, Git 5274a1808982249570832da07c0548653d1cb454. The original single ordinary-data archive read, terminal 0b6873 / exit 0, remains in Git 2e4baa0fb839baa855f6a3296441463836143919. Neither extraction nor that program was repeated.

The .text section begins at file offset 64. This packet uses the already verified in-memory slice .text [65030,65767), 737 bytes, content Git 201ff2dcafe309b153cf15296412da16582d0b15, SHA256 f88cb04e9fd0f4cf60504a030eaa3c59d2112860fdd20c201e1649cdc633688b. A content identity does not assert availability of a separate bare binary blob.

The complete source is src/x86_native_dispatch_failstop.hepta, Git ce006809b65d2b8f51b3abcfd1fb3cb95e7f38c6. Its f34 definition begins at byte 76063 and is included in the relation: 932 bytes, content Git ede79d4afd9ce910bc49dda348c4fec1a4f7ffd3. The source f32/f33 definitions have separate whole-body identities. Their implementations remain opaque here.

The literal manual table has 119 rows with no gap or overlap, matching all 737 bytes. It also records 22 source slots, eight relative-control equations, five fresh ZF dependencies, 38 syntactic ordinary stores and three implicit PUSH/CALL control writes. All three static row lists together cover the complete body.

## RDMSR and normal-return width

RDMSR is the two bytes 0f32 at [65160,65162). RCX is freshly loaded with 27. The independent normal-event contract returns lo in zero-extended RAX and hi in zero-extended RDX, with both halves in the full u32 range. SHL RDX,32 and OR RAX,RDX then give m = lo + 2^32*hi, stored at P-144.

The [official Intel SDM RDMSR entry](https://cdrdv2-public.intel.com/782156/325383-sdm-vol-2abcd.pdf#page=1271), Vol. 2B 4-537, documents ECX selection, EDX:EAX output halves and clearing of upper RDX/RAX on Intel 64. It also states privilege and valid-MSR requirements. That architectural description supports the explicit width contract; it does not establish that this machine supports or successfully completes the read, nor any concrete MSR/APIC state. No hardware was probed.

The record treats normal completion as a premise. Flags from this event and its packing instructions are not used by subsequent control decisions.

## Calls, phi transfers and fresh flags

P denotes f34 RBP after its prologue. Its own allocation is [P-944,P), and complete own activation is [P-944,P+16), including saved BP and incoming RET. The saved output pointer is at P-8. Both calls use outgoing slots starting at P-944 with 16-byte stride and result cell [P-432,P-424).

| CALL | Exact target | Arguments | Original value that must survive |
| --- | --- | --- | --- |
| 65274, next 65279, displacement -6582 | 58697, source f32 | Six original full-u64 inputs | m at P-144 |
| 65584, next 65589, displacement -2087 | 63502, source f33 | 4276092928 and m | Original r at P-272 |

Each callee must separately preserve the entire activation [P-944,P+16) except its designated result qword, plus enclosing frames and their external arguments, outputs and code. Source/native pairing at each target is an explicit opaque correspondence boundary. Numeric separation does not prove this behavioral condition or physical nonalias.

The first branch sends m and r through two scratch cells to am and ar. Its false edge sends r to rc. Following f33, the true edge reloads original ar and sends it to rc; the false edge has no parameters and reaches the constant-71 block. All scratch reuse occurs after the relevant callee has normally returned.

Three 64-bit CMP instructions feed SETE and MOVZX EAX,AL. The resulting stored booleans are full-qword 0/1. The first two are combined by OR/AND-1. The five ZF dependencies are:

| Writer | Consumer | Predicate |
| --- | --- | --- |
| CMP 65341 | SETE 65344 | r == 0 |
| CMP 65371 | SETE 65374 | r == 64 |
| TEST 65422 | JE 65425 | accepted == 0 |
| CMP 65634 | SETE 65637 | a == 0 |
| TEST 65657 | JE 65660 | ok == 0 |

The normal path lists contain 75, 106 and 104 own instruction positions, respectively. Each CALL and RDMSR is one opaque cut in those static lists. These are not execution counts. There are two normal RET sites, 65743 and 65766, and no UD2 in this body.

## Conditional composition with the already reviewed f0

The original f0 relation is Git 920fb5102951b6034f1349447eaba6b076b338bc, READY 440f44204b67c24e0cbb6a5571ae0ec4382e236e. Its eight historical premises are retained unchanged in the new record.

If B0 is f0 RBP, its CALL and f34 PUSH yield B34 = B0-976. f34's own allocation begins at B0-1920; its complete own activation ends at B0-960. Its output pointer is B0-448, exactly f0's designated temporary-result qword. The f34 ordinary write footprint, normal-return geometry, independent nested-event preservation and physical separation instantiate the prior f0 opaque cut. f34 preservation is not assumed again as a circular conclusion.

The composed value relation permits r in {65,66,69} directly, or r in {0,64} when a==0. Other normally completing combinations reach f0 UD2. f34 has already written f0's temporary result on all these normal f34 returns; rejecting cases have zero writes only to f0's separate external output.

B0-1920 describes only the two known frame allocations and control layout. Nested CALLs already use control cells below it, and the complete child frames remain outside this packet. It is not a transitive stack bound.

## Preserved limits

All ten new premises are explicit in the JSON: normal accesses and stack probe; independent RDMSR width/completion; both full-u64 call contracts; complete caller and ancestor preservation; physical separation; no asynchronous interference; valid normal returns and applicable CET state. Exceptional RDMSR or callee behavior is outside the normal-event cases.

No relation is transferred to the distinct terminal_dispatch object, despite a source-body alias. No f32/f33 device implementation, APIC/IRQ protocol, public ABI, whole-kernel/SMP/runtime property or remaining whole-system gate is upgraded. This packet used no new OS process, extraction, decoder, author method, compiler, HIA program, target, owner or guest. Git refs remain ROOT-owned.
