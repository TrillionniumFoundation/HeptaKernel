"""Independent ordinary-byte reference for witness297 contract revision1.

The new transition is authored from the written contract, independently of
the new HIA author. It calls an explicitly supplied ordinary observe model.
It never calls a scheduler, clock, EOI, account entry or native component.
Merely reading/parsing this file does not execute the reference or cases.
"""
from dataclasses import dataclass
from typing import Callable

CONTRACT_SHA256 = '661f054c259fbb13be18c209c51b8d71d17831e2026eeaf4efaa4294cc4b9045'
RECEIPT_MODEL_SHA256 = '3251c2cd89968ce56a503384de8d80cac7d727208070f96969024eb029f4beff'
MAX = (1 << 64) - 1
OK, INVALID, STALE, INCOMPLETE = 0, (1 << 64) - 22, (1 << 64) - 11, (1 << 64) - 115
ARMED, DISPATCH_RETURNED, EOI_RETURNED, OUTER_DECISION_RECORDED = 1, 2, 3, 4
IDLE, CAPTURED, PENDING, ACCOUNTED = 1, 2, 3, 4


@dataclass(frozen=True)
class ProviderReply:
    status: int
    public800: bytes
    work2216: bytes


ObserveProvider = Callable[[bytes, bytes, bytes], ProviderReply]


@dataclass(frozen=True)
class Result:
    status: int
    public800: bytes
    work2328: bytes
    reason: str
    provider_calls: int = 0
    observation112: bytes | None = None
    accounting_event_committed: bool = False


class DependencyContractError(RuntimeError):
    """The selected ordinary provider failed its separately fixed contract."""


def words(raw: bytes) -> list[int]:
    if type(raw) is not bytes or len(raw) % 8:
        raise ValueError('internal reference word input')
    return [int.from_bytes(raw[at:at + 8], 'little') for at in range(0, len(raw), 8)]


def packed(values: list[int] | tuple[int, ...]) -> bytes:
    if any(type(value) is not int or value < 0 or value > MAX for value in values):
        raise ValueError('internal reference word domain')
    return b''.join(value.to_bytes(8, 'little') for value in values)


def _capsule_canonical(w: list[int]) -> bool:
    # The six historical dispatch arguments remain full numeric words here.
    # Ineligible raw outcomes must still have a valid, retainable record.
    if not (w[0] == 1 and w[2] == 1 and w[1] in (1, 2, 3, 4)
            and w[3] == w[30] == w[31] == 0
            and all(w[index] != 0 for index in (4, 5, 6, 8, 12, 13))
            and w[9] < MAX and w[11] >= w[10]
            and all(w[index] in (0, 1) for index in (20, 22, 24, 26))
            and 0 <= w[28] <= 3):
        return False
    phase, code = w[1], w[21]
    accepted = code in (0, 64)
    if phase == ARMED:
        return all(value == 0 for value in w[20:32])
    if w[20] != 1:
        return False
    if phase == DISPATCH_RETURNED:
        if any(w[index] != 0 for index in (24, 25, 28, 29)):
            return False
        if accepted:
            return w[22] == 1 and w[26] == w[27] == 0
        return w[22] == w[23] == 0 and w[26] == 1 and w[27] == code
    if phase == EOI_RETURNED:
        expected_terminal = code if w[25] == 0 else 71
        return (accepted and w[22] == w[24] == w[26] == 1
                and w[27] == expected_terminal and w[28] == w[29] == 0)
    # phase4 records the source branch selected, never a claim that IRET or
    # a trap has actually executed. No historical pointer is dereferenced.
    if accepted:
        if not (w[22] == w[24] == w[26] == 1):
            return False
        if w[25] != 0:
            return w[27] == 71 and w[28] == 3 and w[29] == 0
        return (w[27] == code and
                ((w[28] == 1 and w[29] != 0) or (w[28] == 3 and w[29] == 0)))
    if not (w[22] == w[23] == w[24] == w[25] == 0
            and w[26] == 1 and w[27] == code):
        return False
    if code in (65, 66, 69):
        return w[28] == 2 and w[29] == code
    return w[28] == 3 and w[29] == 0


def _preempt_shape(w: list[int]) -> tuple[int, int, int] | None:
    dispatch = w[14]
    count = (dispatch >> 32) & 63
    departure = (dispatch >> 38) & 31
    selected = (dispatch >> 43) & 31
    reason = dispatch >> 48
    prior, ready = w[15], w[19]
    bits, generation = ready & ((1 << 32) - 1), ready >> 32
    if not (reason == 0 and 3 <= count <= 32
            and departure < count - 1 and selected < count - 1
            and departure == (prior & 31) and prior < MAX - 31):
        return None
    # All shifts below follow their numeric-domain checks.
    if bits >> (count - 1) or bits & (1 << departure):
        return None
    if w[21] == 64:
        if not (selected == departure and bits == 0
                and w[23] == prior and generation < (1 << 32) - 1):
            return None
    else:
        after = (prior & (MAX ^ 31)) + 32 + selected
        if not (selected != departure and bits == 1 << selected
                and w[23] == after and generation < (1 << 32) - 2):
            return None
    return count, departure, selected


def witness_observe(capsule256: bytes, public800: bytes, work2328: bytes,
                    provider: ObserveProvider) -> Result:
    """The complete new reference transition; all byte buffers are ordinary."""
    if any(type(value) is not bytes for value in (capsule256, public800, work2328)):
        raise TypeError('reference requires immutable ordinary bytes')

    def refused(code: int, reason: str) -> Result:
        return Result(code, public800, work2328, reason)

    if (len(capsule256), len(public800), len(work2328)) != (256, 800, 2328):
        return refused(INVALID, '1-exact-root-lengths')
    w = words(capsule256)
    if not _capsule_canonical(w):
        return refused(INVALID, '2-capsule-canonical')
    if w[1] == ARMED or w[21] not in (0, 64):
        return refused(INCOMPLETE, '3-no-accepted-dispatch-return')
    preempt = _preempt_shape(w)
    if preempt is None:
        return refused(INVALID, '4-preempt-numeric-domain')
    count, departure, selected = preempt
    h, r, o = words(public800[:160]), words(public800[160:320]), words(public800[320:800])
    if not (h[0] == h[18] == 1 and h[1] in (IDLE, CAPTURED, PENDING, ACCOUNTED)
            and all(h[index] != 0 for index in (2, 3, 4)) and 3 <= h[19] <= 32):
        return refused(INVALID, '5-public-local-header-domain')
    if h[1] == IDLE:
        return refused(INCOMPLETE, '5-IDLE-no-retained-event')
    if not (h[6] != 0 and h[7] < MAX and o[4] != o[5]
            and o[4] < h[19] - 1 and o[5] < h[19] - 1
            and r[0] == r[19] == 1 and r[1] != 0 and r[2] != 0
            and r[4] < MAX and r[13] >= r[5]):
        return refused(INVALID, '6-public-local-retained-domain')
    if not (w[4:10] == h[2:8] and count == h[19]
            and w[9] == r[4] and w[10] == r[5] and w[11] == r[13]
            and w[12] == r[1] and w[13] == r[2] and w[7] == r[3]
            and w[15] == r[7] and departure == r[6] and selected == r[14]
            and w[23] == r[15]):
        return refused(STALE, '7-retained-context-mismatch')
    if departure not in (o[4], o[5]) or selected not in (o[4], o[5]):
        return refused(INVALID, '8-two-member-cohort')
    observation = packed([1, w[4], w[5], w[6], w[7], w[8], w[9], 0,
                          w[15], w[23], w[21], w[24], w[25], w[27]])
    reply = provider(observation, public800, work2328[112:2328])
    if not isinstance(reply, ProviderReply):
        raise DependencyContractError('provider result type')
    if type(reply.status) is not int or not 0 <= reply.status <= MAX:
        raise DependencyContractError('provider full-u64 status')
    if (type(reply.public800), type(reply.work2216)) != (bytes, bytes):
        raise DependencyContractError('provider byte result type')
    if (len(reply.public800), len(reply.work2216)) != (800, 2216):
        raise DependencyContractError('provider result lengths')
    if reply.work2216 != work2328[112:2328]:
        raise DependencyContractError('fixed observe must preserve all2216 work bytes')
    if reply.status and reply.public800 != public800:
        raise DependencyContractError('normal nonzero observe changed public')
    if reply.public800[160:] != public800[160:]:
        raise DependencyContractError('observe changed retained request or accounting owner')
    return Result(reply.status, reply.public800, observation + reply.work2216,
                  '9-provider-observe-return', 1, observation)

# Exact retained byte seeds; no old model was executed to materialize them.
SEED_REPORT_SHA256 = '3ef0f53d967482120d85ce93974c13c4a35f85413d4b76bc17863ae0e1b29894'
SEED_HEX = {'CAPTURED_SWITCH': '0100000000000000020000000000000001d200000000000002d200000000000003d200000000000003000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000200000000000000001000000000000000cc100000000000001e00000000000000300000000000000000000000000000013000000000000000100000000000000010000000000000000000000000000001f0000000000000001a10000000000001f0000000000000002b10000000000001a0000000000000002000000000000002200000000000000010000000000000001000000000000000000000000000000010000000000000001000000000000000cc100000000000001e000000000000003000000000000000100000000000000020000000000000000000000000000000100000000000000000000000000000013000000000000000000000000000000010000000000000001000000000000001f0000000000000001a10000000000000c000000000000000100000000000000000000000000000002000000000000000000000000000000010000000000000001000000000000001f0000000000000002b10000000000001f0000000000000001a100000000000000000000000000000c0000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000200000000000000003b10000000000001f0000000000000001a100000000000000000000000000000c00000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000', 'PENDING_SWITCH': '0100000000000000030000000000000001d200000000000002d200000000000003d200000000000003000000000000000100000000000000000000000000000000000000000000000100000000000000220000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000200000000000000001000000000000000cc100000000000001e00000000000000300000000000000000000000000000013000000000000000100000000000000010000000000000000000000000000001f0000000000000001a10000000000001f0000000000000002b10000000000001a0000000000000002000000000000002200000000000000010000000000000001000000000000000000000000000000010000000000000001000000000000000cc100000000000001e000000000000003000000000000000100000000000000020000000000000000000000000000000100000000000000000000000000000013000000000000000000000000000000010000000000000001000000000000001f0000000000000001a10000000000000c000000000000000100000000000000000000000000000002000000000000000000000000000000010000000000000001000000000000001f0000000000000002b10000000000001f0000000000000001a100000000000000000000000000000c0000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000200000000000000003b10000000000001f0000000000000001a100000000000000000000000000000c00000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000', 'ACCOUNTED_SWITCH': '0100000000000000040000000000000001d200000000000002d200000000000003d20000000000000300000000000000010000000000000000000000000000000100000000000000010000000000000022000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a000000000000000100000000000000200000000000000001000000000000000cc100000000000001e00000000000000300000000000000000000000000000013000000000000000100000000000000010000000000000000000000000000001f0000000000000001a10000000000001f0000000000000002b10000000000001a0000000000000002000000000000002200000000000000010000000000000001000000000000000000000000000000010000000000000001000000000000000cc100000000000001e00000000000000300000000000000010000000000000002000000000000000100000000000000220000000000000001000000000000001a000000000000000100000000000000010000000000000001000000000000001f0000000000000001a10000000000000c000000000000000100000000000000000000000000000002000000000000000000000000000000010000000000000001000000000000001f0000000000000002b10000000000001f0000000000000001a100000000000001000000000000000c0000000000000001000000000000000000000000000000070000000000000000000000000000000700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000200000000000000003b10000000000001f0000000000000001a100000000000000000000000000000c00000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000', 'CAPTURED_STAY': '0100000000000000020000000000000001d200000000000002d200000000000003d200000000000003000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000200000000000000001000000000000000cc100000000000001e00000000000000300000000000000000000000000000013000000000000000100000000000000010000000000000000000000000000001f0000000000000001a10000000000001f0000000000000002b10000000000001a0000000000000001000000000000000100000000000000010000000000000001000000000000000000000000000000010000000000000001000000000000000cc100000000000001e000000000000003000000000000000100000000000000020000000000000000000000000000000100000000000000000000000000000013000000000000000000000000000000010000000000000001000000000000001f0000000000000001a10000000000000c000000000000000100000000000000000000000000000002000000000000000000000000000000010000000000000001000000000000001f0000000000000002b10000000000001f0000000000000001a100000000000000000000000000000c0000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000200000000000000003b10000000000001f0000000000000001a100000000000000000000000000000c00000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000', 'ACCOUNTED_STAY': '0100000000000000040000000000000001d200000000000002d200000000000003d20000000000000300000000000000010000000000000000000000000000000100000000000000010000000000000001000000000000000200000000000000400000000000000001000000000000000000000000000000010000000000000040000000000000001a000000000000000100000000000000200000000000000001000000000000000cc100000000000001e00000000000000300000000000000000000000000000013000000000000000100000000000000010000000000000000000000000000001f0000000000000001a10000000000001f0000000000000002b10000000000001a0000000000000001000000000000000100000000000000010000000000000001000000000000000000000000000000010000000000000001000000000000000cc100000000000001e00000000000000300000000000000010000000000000002000000000000000000000000000000010000000000000001000000000000001a000000000000000100000000000000010000000000000001000000000000001f0000000000000001a10000000000000c000000000000000100000000000000000000000000000002000000000000000000000000000000010000000000000001000000000000001f0000000000000002b10000000000001f0000000000000001a100000000000001000000000000000c0000000000000001000000000000000000000000000000070000000000000000000000000000000700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000200000000000000003b10000000000001f0000000000000001a100000000000000000000000000000c00000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000', 'IDLE_SEED': '0100000000000000010000000000000001d200000000000002d200000000000003d20000000000000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000cc100000000000001e000000000000003000000000000000100000000000000020000000000000000000000000000000100000000000000000000000000000013000000000000000000000000000000010000000000000001000000000000001f0000000000000001a10000000000000c000000000000000100000000000000000000000000000002000000000000000000000000000000010000000000000001000000000000001f0000000000000002b10000000000001f0000000000000001a100000000000000000000000000000c0000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000200000000000000003b10000000000001f0000000000000001a100000000000000000000000000000c00000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000', 'MAX_ORDINAL_CAPTURED': '0100000000000000020000000000000001d200000000000002d200000000000003d20000000000000300000000000000ffffffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000200000000000000001000000000000000cc100000000000001e00000000000000300000000000000000000000000000013000000000000000100000000000000010000000000000000000000000000001f0000000000000001a10000000000001f0000000000000002b10000000000001a0000000000000002000000000000002200000000000000010000000000000001000000000000000000000000000000010000000000000001000000000000000cc100000000000001e000000000000003000000000000000100000000000000020000000000000000000000000000000100000000000000000000000000000013000000000000000000000000000000010000000000000001000000000000001f0000000000000001a10000000000000c000000000000000100000000000000000000000000000002000000000000000000000000000000010000000000000001000000000000001f0000000000000002b10000000000001f0000000000000001a100000000000000000000000000000c0000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000200000000000000003b10000000000001f0000000000000001a100000000000000000000000000000c00000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000', 'MAX_ORDINAL_ACCOUNTED': '0100000000000000040000000000000001d200000000000002d200000000000003d20000000000000300000000000000ffffffffffffffff00000000000000000100000000000000010000000000000022000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a000000000000000100000000000000200000000000000001000000000000000cc100000000000001e00000000000000300000000000000000000000000000013000000000000000100000000000000010000000000000000000000000000001f0000000000000001a10000000000001f0000000000000002b10000000000001a0000000000000002000000000000002200000000000000010000000000000001000000000000000000000000000000010000000000000001000000000000000cc100000000000001e00000000000000300000000000000010000000000000002000000000000000100000000000000220000000000000001000000000000001a000000000000000100000000000000010000000000000001000000000000001f0000000000000001a10000000000000c000000000000000100000000000000000000000000000002000000000000000000000000000000010000000000000001000000000000001f0000000000000002b10000000000001f0000000000000001a100000000000001000000000000000c0000000000000001000000000000000000000000000000070000000000000000000000000000000700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000200000000000000003b10000000000001f0000000000000001a100000000000000000000000000000c00000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000', 'MAX_STAMP_CAPTURED_STAY': '0100000000000000020000000000000001d200000000000002d200000000000003d200000000000003000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000200000000000000001000000000000000cc100000000000001e000000000000003000000000000000000000000000000ffffffffffffffff0100000000000000010000000000000000000000000000001f0000000000000001a10000000000001f0000000000000002b1000000000000ffffffffffffffff01000000000000000100000000000000000000000000000001000000000000000000000000000000010000000000000001000000000000000cc100000000000001e0000000000000030000000000000001000000000000000200000000000000000000000000000001000000000000000000000000000000ffffffffffffffff0000000000000000010000000000000001000000000000001f0000000000000001a10000000000000c000000000000000100000000000000000000000000000002000000000000000000000000000000010000000000000001000000000000001f0000000000000002b10000000000001f0000000000000001a100000000000000000000000000000c0000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000200000000000000003b10000000000001f0000000000000001a100000000000000000000000000000c00000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'}
SEED_PROVENANCE = [{'name': 'CAPTURED_SWITCH', 'index': 26, 'abstract_index': 26, 'side': 'after', 'original_name': 'lifecycle-capture', 'source_record_canonical_sha256': '190960a68ecd29c8e253ea28e1773d0ffb70f0dd971ddb3a7d3d6b8ad0e77afe', 'public_sha256': 'e62dc730b7f7602143db165c135fd9ce9f462bcef253c15fc2b95d851b0a3892', 'source_numeric_seeded_state': False, 'source_numeric_seed_history_dependency': False}, {'name': 'PENDING_SWITCH', 'index': 31, 'abstract_index': 31, 'side': 'after', 'original_name': 'lifecycle-observe', 'source_record_canonical_sha256': '40da85ef512daf0d0da40b3298aa2b3f55c8ac6ca92e364f4591f0affb250bfd', 'public_sha256': '9a1ff1e726093f2ecaf01456f3a5ec65739d15ab195c7db61b96e8b401df4b2e', 'source_numeric_seeded_state': False, 'source_numeric_seed_history_dependency': False}, {'name': 'ACCOUNTED_SWITCH', 'index': 41, 'abstract_index': 53, 'side': 'before', 'original_name': 'exact-replay-ACCOUNTED', 'source_record_canonical_sha256': 'a69e4ef52ded23e383f50151b751c5e1fcfce5d2eed22f7378eb7a091ed1a1a4', 'public_sha256': '7b116483b69783570c93c82780543a0bc09f78fc6254a9e665bf0521088d6715', 'source_numeric_seeded_state': True, 'source_numeric_seed_history_dependency': False}, {'name': 'CAPTURED_STAY', 'index': 152, 'abstract_index': 173, 'side': 'before', 'original_name': 'EOI-before-account-0-0-observe', 'source_record_canonical_sha256': '2b840a498dd9334e5dd974faab3d9e69b54f1e0e186fe899d27a13d601621dc0', 'public_sha256': '96dd204591b76ff75e3ce08ff6c6aea600d2ff2723f88ce63fd99821d5a25219', 'source_numeric_seeded_state': True, 'source_numeric_seed_history_dependency': False}, {'name': 'ACCOUNTED_STAY', 'index': 153, 'abstract_index': 174, 'side': 'after', 'original_name': 'EOI-before-account-0-0-account', 'source_record_canonical_sha256': '8a3a1d98733e73caaf650f9df20455d0242a119f63f3c40af19b8b9bce3cca95', 'public_sha256': '4fc4897da66de26bca05145b056fd516638ac1616a00517bcf5fbd9111aad6e3', 'source_numeric_seeded_state': False, 'source_numeric_seed_history_dependency': True}, {'name': 'IDLE_SEED', 'index': 0, 'abstract_index': 0, 'side': 'after', 'original_name': 'lifecycle-init', 'source_record_canonical_sha256': '7583fde0b422e4ef138ffae62650deb8ed69eb5e0d8cb01b84c2c0d9f0ba19d1', 'public_sha256': '58eb1f4e7a93cdd578dd3029f952787c8b4a70769eb58f45b645b3146cf4fca3', 'source_numeric_seeded_state': False, 'source_numeric_seed_history_dependency': False}, {'name': 'MAX_ORDINAL_CAPTURED', 'index': 35, 'abstract_index': 47, 'side': 'before', 'original_name': 'ordinal-MAX-replay-CAPTURED', 'source_record_canonical_sha256': 'b4b756a98558ed33f49d212d0d3dca1ef10b796a458125cbe355507852a6eec4', 'public_sha256': '24e14436019f98aa23fa1f810b470d662ea415ee3b7e51b842da686c3b0d3967', 'source_numeric_seeded_state': True, 'source_numeric_seed_history_dependency': False}, {'name': 'MAX_ORDINAL_ACCOUNTED', 'index': 43, 'abstract_index': 55, 'side': 'before', 'original_name': 'ordinal-MAX-replay-ACCOUNTED', 'source_record_canonical_sha256': '5c5e5082ad1d4bfd0d696e87fd0630edb8e537169e53326b56873c52592ea3fa', 'public_sha256': 'd1c193f4431839195a33386eb43d7899129bba806cb9bfb8cb880ed8eec19b10', 'source_numeric_seeded_state': True, 'source_numeric_seed_history_dependency': False}, {'name': 'MAX_STAMP_CAPTURED_STAY', 'index': 139, 'abstract_index': 151, 'side': 'before', 'original_name': 'zero-duration-18446744073709551615-EOI71', 'source_record_canonical_sha256': '1ddc954b9f09e109b85dfb50f2d1832db83ea1ee92b55eb87879ad290f1e2f07', 'public_sha256': 'a6cef1b00ef00086a75c62f25550dac59699036cec5b853b7e55cab04c31fab7', 'source_numeric_seeded_state': False, 'source_numeric_seed_history_dependency': True}]

@dataclass(frozen=True)
class Case:
    name: str
    capsule256: bytes
    public800: bytes
    work2328: bytes
    expected_status: int
    expected_public800: bytes
    expected_work2328: bytes
    expected_provider_calls: int
    category: str
    history: str | None = None
    model_only_shape: bool = False
    synthetic_provider_status: int | None = None


def _seed(name: str) -> bytes:
    return bytes.fromhex(SEED_HEX[name])


def _patch(raw: bytes, changes: dict[int, int]) -> bytes:
    data = words(raw)
    for index, value in changes.items():
        data[index] = value
    return packed(data)


def _capsule(public: bytes, phase: int = DISPATCH_RETURNED,
             eoi: int = 0, disposition: int = 0) -> bytes:
    """Construct supplied numeric data only; this is never a real writer."""
    h, r = words(public[:160]), words(public[160:320])
    old_slot, new_slot = r[6], r[14]
    raw = 64 if old_slot == new_slot else 0
    w = [0] * 32
    w[0:3] = [1, phase, 1]
    w[4:10] = h[2:8]
    w[10:14] = [r[5], r[13], r[1], r[2]]
    w[14] = 0x2000 | (h[19] << 32) | (old_slot << 38) | (new_slot << 43)
    w[15:20] = [r[7], 0x3000 | (0x4000 << 32),
                0x8000 | (0xc000 << 32), 0x10000 | (0x14000 << 32),
                0 if raw == 64 else 1 << new_slot]
    if phase != ARMED:
        w[20:24] = [1, raw, 1, r[15]]
    if phase in (EOI_RETURNED, OUTER_DECISION_RECORDED):
        w[24:28] = [1, eoi, 1, raw if eoi == 0 else 71]
    if phase == OUTER_DECISION_RECORDED:
        w[28] = disposition
        w[29] = 0x8000 if disposition == 1 else 0
    return packed(w)


def _project_for_case(capsule: bytes) -> bytes:
    # Independent field-table transcription; no new transition call.
    w = words(capsule)
    fields = [1] + [w[index] for index in (4, 5, 6, 7, 8, 9)] + [0]
    fields += [w[index] for index in (15, 23, 21, 24, 25, 27)]
    return packed(fields)


def _pending_expected(public: bytes, capsule: bytes) -> bytes:
    # Explicit old-consumer header publication. Retained640 bytes unchanged;
    # the separately fixed observe model must agree during future execution.
    h, w = words(public[:160]), words(capsule)
    h[1] = PENDING
    h[9:17] = [w[15], w[23], 1 if w[21] == 0 else 2,
               w[21], w[24], w[25], w[24], w[27]]
    return packed(h) + public[160:]


def _enriched_expected(public: bytes, eoi: int) -> bytes:
    h = words(public[:160])
    h[13:17] = [1, eoi, 1, h[12] if eoi == 0 else 71]
    return packed(h) + public[160:]


def cases() -> list[Case]:
    """Build ordinary-byte inventory; no transition or provider call."""
    result = []
    work = bytes((17 + 29 * index) & 255 for index in range(2328))
    capture = _seed('CAPTURED_SWITCH')
    stay = _seed('CAPTURED_STAY')
    cap, staycap = _capsule(capture), _capsule(stay)

    def add(name, capsule=cap, public=capture, code=INVALID, calls=0,
            expected=None, before_work=work, category='numeric-refusal',
            history=None, shape=False, synthetic=None):
        expected_public = public if expected is None else expected
        expected_work = (_project_for_case(capsule) + before_work[112:]
                         if calls else before_work)
        result.append(Case(name, capsule, public, before_work, code,
                           expected_public, expected_work, calls, category,
                           history, shape, synthetic))
        return expected_public, expected_work

    add('switch-basic', code=OK, calls=1, expected=_seed('PENDING_SWITCH'), category='success')
    add('stay-basic', staycap, stay, OK, 1, _pending_expected(stay, staycap), category='success')
    # A numeric relabelling of an exact retained seed, not an actual lifetime.
    count3 = _patch(capture, {19: 3, 44: 0, 45: 1, 47: 0,
                              26: 0, 27: 0, 34: 1, 35: 33})
    count3cap = _capsule(count3)
    add('count3-nonidle-pair', count3cap, count3, OK, 1,
        _pending_expected(count3, count3cap), category='numeric-seed-success')
    for raw_eoi in (0, 6, 8, 9, 11, 13, 1 << 32, 1 << 63, MAX):
        for public, kind in ((capture, 'switch'), (stay, 'stay')):
            c = _capsule(public, EOI_RETURNED, raw_eoi)
            add(f'EOI-{kind}-{raw_eoi}', c, public, OK, 1,
                _pending_expected(public, c), category='numeric-EOI-data')
    for disposition in (1, 3):
        c = _capsule(capture, OUTER_DECISION_RECORDED, 0, disposition)
        add(f'outer-EOI0-choice-{disposition}', c, capture, OK, 1,
            _pending_expected(capture, c), category='outer-choice-data')
    c = _capsule(capture, OUTER_DECISION_RECORDED, 9, 3)
    add('outer-EOI9-failstop-choice', c, capture, OK, 1,
        _pending_expected(capture, c), category='outer-choice-data')
    add('ARMED-not-observed', _capsule(capture, ARMED), code=INCOMPLETE)
    for code in (1, 65, 66, 67, 69, 70, 71, 1 << 32, 1 << 63, MAX):
        c = _patch(cap, {21: code, 22: 0, 23: 0, 26: 1, 27: code})
        add(f'raw-unaccepted-{code}', c, code=INCOMPLETE, category='raw-record-data')
        c = _patch(c, {1: OUTER_DECISION_RECORDED,
                       28: 2 if code in (65, 66, 69) else 3,
                       29: code if code in (65, 66, 69) else 0})
        add(f'outer-unaccepted-{code}', c, code=INCOMPLETE, category='raw-record-data')
    bad_common = [(0, 0), (0, 1 << 32 | 1), (1, 0), (1, 5), (2, 0),
                  (3, 1), (4, 0), (5, 0), (6, 0), (8, 0), (9, MAX),
                  (10, MAX), (12, 0), (13, 0), (20, 0), (20, 2),
                  (22, 0), (22, 2), (24, 1), (24, 2), (25, 9),
                  (26, 1), (26, 2), (27, 71), (28, 1), (28, 4),
                  (29, 0x8000), (30, 1), (31, 1)]
    for word, value in bad_common:
        add(f'capsule-word-{word}-bad-{value}', _patch(cap, {word: value}))
    c = _capsule(capture, EOI_RETURNED, 9)
    for word, value in ((20, 0), (21, 65), (22, 0), (24, 0), (26, 0),
                        (27, 0), (28, 3), (29, 0x8000)):
        add(f'EOI-phase-word-{word}-bad', _patch(c, {word: value}))
    c = _capsule(capture, OUTER_DECISION_RECORDED, 0, 1)
    for word, value in ((28, 0), (28, 2), (29, 0), (25, 9), (27, 71)):
        add(f'outer-phase-word-{word}-bad-{value}', _patch(c, {word: value}))

    base_words = words(cap)
    packed_base = base_words[14]
    for label, changes in (
        ('reason1', {14: packed_base | (1 << 48)}),
        ('reason-high', {14: packed_base | (1 << 63)}),
        ('count2', {14: (packed_base & ~(63 << 32)) | (2 << 32)}),
        ('count33', {14: (packed_base & ~(63 << 32)) | (33 << 32)}),
        ('prior-threshold', {15: MAX - 31}), ('prior-MAX', {15: MAX}),
        ('wrong-after', {23: base_words[23] + 32}),
        ('ready-departure', {19: base_words[19] | 2}),
        ('ready-third', {19: base_words[19] | 8}),
        ('ready-idle', {19: base_words[19] | (1 << 31)}),
        ('switch-no-peer', {19: 0}),
        ('switch-generation-limit', {19: ((1 << 32) - 2) << 32 | base_words[19]}),
        ('switch-generation-MAX', {19: ((1 << 32) - 1) << 32 | base_words[19]})):
        add(label, _patch(cap, changes), category='preempt-domain')
    c = _patch(cap, {19: ((1 << 32) - 3) << 32 | base_words[19]})
    add('switch-generation-last-valid', c, code=OK, calls=1,
        expected=_seed('PENDING_SWITCH'), category='success-boundary')
    for generation, code in (((1 << 32) - 2, OK), ((1 << 32) - 1, INVALID)):
        c = _patch(staycap, {19: generation << 32})
        add(f'stay-generation-{generation}', c, stay, code, int(code == 0),
            _pending_expected(stay, c) if code == 0 else None, category='preempt-boundary')
    # These supplied records keep departure==prior&31 and retained context
    # coherent. Their refusals isolate the unconditional prior bound.
    invalid_prior = MAX - 30  # low5==1; its SWITCH result wraps to slot2.
    bad_prior_switch = _patch(capture, {27: invalid_prior, 35: 2, 47: invalid_prior})
    add('prior-same-low5-wrapped-switch-invalid', _capsule(bad_prior_switch),
        bad_prior_switch, category='prior-boundary-numeric-seed')
    bad_prior_stay = _patch(stay, {27: invalid_prior, 35: invalid_prior, 47: invalid_prior})
    add('prior-same-low5-stay-invalid', _capsule(bad_prior_stay),
        bad_prior_stay, category='prior-boundary-numeric-seed')
    last_slot1_prior = MAX - 62  # largest admissible prior with low5==1.
    last_prior_stay = _patch(stay, {27: last_slot1_prior, 35: last_slot1_prior,
                                  47: last_slot1_prior})
    c = _capsule(last_prior_stay)
    add('prior-same-slot-last-valid', c, last_prior_stay, OK, 1,
        _pending_expected(last_prior_stay, c), category='prior-boundary-numeric-seed')
    # Ordinary numeric ACCOUNTED seed, not an issued lifetime. Preserve the
    # exact old-consumer equations O26+O46==O10 and oldseq==retainedR18+1.
    high_accounted = _seed('ACCOUNTED_SWITCH')
    high_words = words(high_accounted)
    high_accounted = _patch(high_accounted,
        {index: high_words[index] + (1 << 63) for index in (7, 8, 24, 38, 50, 66)})
    c = _capsule(high_accounted)
    add('high-beforetoken-ACCOUNTED-exact-replay', c, high_accounted, OK, 1,
        high_accounted, category='high-token-numeric-seed')
    add('high-beforetoken-same-low32-mismatch', _patch(c, {9: words(c)[9] ^ (1 << 63)}),
        high_accounted, STALE, category='high-token-numeric-seed')
    for word, value in ((0, 0), (1, 0), (2, 0), (3, 0), (4, 0),
                        (18, 0), (19, 2), (6, 0), (7, MAX),
                        (44, 2), (44, 31), (44, 1 << 32 | 1),
                        (20, 0), (39, 0), (21, 0), (22, 0), (24, MAX)):
        add(f'public-local-word-{word}-bad-{value}', public=_patch(capture, {word: value}),
            category='partial-public-domain')
    add('public-IDLE', public=_seed('IDLE_SEED'), code=INCOMPLETE)
    for word in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13):
        changed = base_words[word] + 1
        if changed > MAX:
            changed = base_words[word] - 1
        add(f'context-word-{word}-other', _patch(cap, {word: changed}),
            code=STALE, category='context')
    add('count-domain-valid-other', _patch(cap, {14: (packed_base & ~(63 << 32)) | (31 << 32)}),
        code=STALE, category='context')
    add('other-pair-cohort', public=_patch(capture, {44: 3, 45: 4}), category='cohort')
    # Full provider canonical checks intentionally occur after local checks.
    add('provider-bad-retained-TGID', public=_patch(capture, {29: 0}),
        calls=1, category='provider-refusal')
    add('provider-bad-owner-version', public=_patch(capture, {40: 0}),
        calls=1, category='provider-refusal')
    add('invalid-capsule-before-bad-public', _patch(cap, {0: 0}),
        _patch(capture, {40: 0}), category='precedence')
    add('context-before-hidden-owner-error', _patch(cap, {4: base_words[4] + 1}),
        _patch(capture, {40: 0}), STALE, category='precedence')
    add('unsupported-before-bad-public', _patch(cap, {21: 65, 22: 0, 23: 0, 26: 1, 27: 65}),
        _patch(capture, {0: 0}), INCOMPLETE, category='precedence')
    for code in (1 << 32, (1 << 63) | 1):
        add(f'synthetic-provider-full64-{code}', code=code, calls=1,
            synthetic=code, category='SYNTHETIC_PROVIDER_REPLY_ONLY')
    for role, offset in (('capsule', -8), ('capsule', 8), ('public', -8),
                         ('public', 8), ('work', -8), ('work', 8)):
        c, p, w = cap, capture, work
        raw = {'capsule': c, 'public': p, 'work': w}[role]
        raw = raw[:offset] if offset < 0 else raw + bytes(offset)
        if role == 'capsule':
            c = raw
        elif role == 'public':
            p = raw
        else:
            w = raw
        add(f'SHAPE_MODEL_ONLY-{role}-{offset}', c, p, before_work=w,
            category='SHAPE_MODEL_ONLY', shape=True)

    for seed_name in ('CAPTURED_SWITCH', 'CAPTURED_STAY', 'MAX_ORDINAL_CAPTURED',
                      'ACCOUNTED_SWITCH', 'MAX_ORDINAL_ACCOUNTED', 'MAX_STAMP_CAPTURED_STAY'):
        p, w = _seed(seed_name), work
        history = 'same-roots-' + seed_name
        c = _capsule(p)
        first_expected = _pending_expected(p, c) if words(p)[1] == CAPTURED else p
        p, w = add(history + '-raw', c, p, OK, 1, first_expected,
                   before_work=w, category='history', history=history)
        p, w = add(history + '-raw-replay', c, p, OK, 1, p,
                   before_work=w, category='history', history=history)
        seen = _capsule(p, EOI_RETURNED, 9)
        p, w = add(history + '-EOI-enrich', seen, p, OK, 1,
                   _enriched_expected(p, 9), before_work=w, category='history', history=history)
        p, w = add(history + '-EOI-replay', seen, p, OK, 1, p,
                   before_work=w, category='history', history=history)
        p, w = add(history + '-EOI-regression', c, p, STALE, 1, p,
                   before_work=w, category='history', history=history)
        conflict = _capsule(p, EOI_RETURNED, 13)
        p, w = add(history + '-EOI-conflict', conflict, p, STALE, 1, p,
                   before_work=w, category='history', history=history)
        outer = _capsule(p, OUTER_DECISION_RECORDED, 9, 3)
        add(history + '-post-EOI-failstop-record', outer, p, OK, 1, p,
            before_work=w, category='history', history=history)
    return result
