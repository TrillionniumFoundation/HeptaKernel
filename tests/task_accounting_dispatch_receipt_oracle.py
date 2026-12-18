"""Independent pure-data oracle for the revision4 receipt protocol.

Source-only draft bound to phase-contract.md SHA256
38fed324cf196e378a0b9e8d619a33134c7f112ceff3311dd2c5fa070f226fec.
No project import, memory address, or native operation exists. The separately
reviewed selftest uses explicit declared byte-record provider fixtures.
The existing245 arithmetic is an explicit abstract callback dependency.
Writing/parsing this file does not execute a model or qualify HIA.
Original245/provider models are never imported or executed.

All normal results preserve input bytes. Private after-bytes express this
reference's staging algorithm; they are not a new public workspace ABI.
The new transition logic is independently expressed with Python integers.
"""

from dataclasses import dataclass
from typing import Callable

MAX = (1 << 64) - 1
PID_MAX = (1 << 31) - 1
OK = 0
INVALID = (1 << 64) - 22
STALE = (1 << 64) - 11
CLOSED = (1 << 64) - 114
EXHAUSTED = (1 << 64) - 75
BUSY = (1 << 64) - 16
INCOMPLETE = (1 << 64) - 115
IDLE, CAPTURED, PENDING, ACCOUNTED = 1, 2, 3, 4


@dataclass(frozen=True)
class ProviderReply:
    status: int
    owner480: bytes
    private1416: bytes


Provider = Callable[[bytes, bytes, bytes], ProviderReply]


@dataclass(frozen=True)
class Result:
    status: int
    record800: bytes
    work2216: bytes
    reason: str
    reference_provider_entries: tuple[str, ...] = ()
    public_changed: bool = False
    accounting_event_committed: bool = False


def _words(raw: bytes) -> list[int]:
    if len(raw) % 8:
        raise ValueError("internal reference word alignment")
    return [int.from_bytes(raw[i:i + 8], "little")
            for i in range(0, len(raw), 8)]


def _pack(words: list[int]) -> bytes:
    if any(type(x) is not int or not 0 <= x <= MAX for x in words):
        raise ValueError("internal reference word domain")
    return b"".join(x.to_bytes(8, "little") for x in words)


def _bytes_only(*values: bytes) -> None:
    if any(type(value) is not bytes for value in values):
        raise TypeError("reference inputs are immutable ordinary byte records")


def _result(status: int, record: bytes, work: bytes, reason: str,
            entries: tuple[str, ...] = (), changed: bool = False,
            event: bool = False) -> Result:
    return Result(status, record, work, reason, entries, changed, event)


def _envelope_domain(e: list[int], previous: bool) -> bool:
    return (e[0] == 1 and e[7] == 0 and
            e[1] != 0 and e[2] != 0 and e[3] != 0 and
            (previous or e[5] != 0))


def _context(e: list[int], h: list[int]) -> bool:
    return e[1:5] == h[2:6]


def _outer_header(o: list[int], count: int, cpu: int) -> bool:
    return (o[0] == 1 and o[1] != 0 and o[2] != 0 and
            o[3] == cpu and 2 <= count <= 32 and
            o[4] != o[5] and o[4] < count and o[5] < count and
            o[6] in (0, 1) and o[8] in (0, 1) and o[11] == 1 and
            (o[7] & 31) == o[4 + o[6]])


def _local_owner(o: list[int], count: int, cpu: int) -> bool:
    if not _outer_header(o, count, cpu):
        return False
    if o[21] != 1 or o[41] != 1:
        return False
    total = o[26] + o[46]
    return total <= MAX and total == o[10]


def _packed(before: int, after: int, old_slot: int,
            next_slot: int, slots: tuple[int, int]) -> bool:
    if old_slot not in slots or next_slot not in slots:
        return False
    if (before & 31) != old_slot or (after & 31) != next_slot:
        return False
    if before >= MAX - 31:
        return False
    if old_slot == next_slot:
        return before == after
    return after == (((before & (MAX ^ 31)) + 32) | next_slot)


def _receipt_data(before: int, after: int, raw: int,
                  seen: int, eoi_raw: int, terminal: int,
                  slots: tuple[int, int]) -> bool:
    if raw not in (0, 64) or seen not in (0, 1):
        return False
    if seen == 0:
        if eoi_raw != 0 or terminal != 0:
            return False
    elif terminal != (raw if eoi_raw == 0 else 71):
        return False
    old_slot, next_slot = before & 31, after & 31
    if not _packed(before, after, old_slot, next_slot, slots):
        return False
    return raw == (0 if old_slot != next_slot else 64)


def _retained(r: list[int], o: list[int]) -> bool:
    if (r[0] != 1 or r[19] != 1 or r[1] == 0 or r[2] == 0 or
            r[1:4] != o[1:4] or r[8] not in (0, 1) or
            r[16] not in (0, 1) or r[13] < r[5] or r[17] != 1 or
            not 1 <= r[9] <= PID_MAX or not 1 <= r[11] <= PID_MAX or
            r[10] == 0 or r[12] == 0 or r[18] >= MAX - 1):
        return False
    if not _packed(r[7], r[15], r[6], r[14], (o[4], o[5])):
        return False
    base = 20 if r[6] == o[4] else 40
    return (o[base + 2] == r[11] and o[base + 3] == r[12] and
            o[base + 4] == r[9] and o[base + 5] == r[10])


def _canonical(h: list[int], r: list[int], o: list[int]) -> bool:
    if (h[0] != 1 or h[1] not in (IDLE, CAPTURED, PENDING, ACCOUNTED) or
            h[2] == 0 or h[3] == 0 or h[4] == 0 or h[18] != 1 or
            not _local_owner(o, h[19], h[5])):
        return False
    phase = h[1]
    if phase == IDLE:
        return not any(h[6:18]) and not any(r) and o[10] == 0
    if h[6] == 0 or h[7] >= MAX or r[4] != h[7] or not _retained(r, o):
        return False
    old_base = 20 if r[6] == o[4] else 40
    old_sequence = o[old_base + 6]
    if phase in (CAPTURED, PENDING):
        if (r[4] != o[10] or r[5] != o[9] or
                r[6] != o[4 + o[6]] or r[7] != o[7] or
                r[8] != o[8] or r[18] != old_sequence):
            return False
    else:
        # Bounds above precede these two additions; both are exact integers.
        if (h[8] != h[7] + 1 or o[10] != h[8] or
                h[17] != r[13] or o[9] != r[13] or
                o[4 + o[6]] != r[14] or o[7] != r[15] or
                o[8] != r[16] or old_sequence != r[18] + 1):
            return False
    if phase == CAPTURED:
        return not any(h[8:18])
    if phase == PENDING and (h[8] != 0 or h[17] != 0):
        return False
    raw = 0 if r[6] != r[14] else 64
    kind = 1 if raw == 0 else 2
    if h[9:13] != [r[7], r[15], kind, raw] or h[15] != h[13]:
        return False
    return _receipt_data(h[9], h[10], h[12], h[13], h[14], h[16],
                         (o[4], o[5]))


def _common(payload: bytes, record: bytes, work: bytes, size: int,
            previous: bool = False):
    _bytes_only(payload, record, work)
    if len(payload) != size or len(record) != 800 or len(work) != 2216:
        return INVALID, None, None, None, None
    e = _words(payload[:64])
    if not _envelope_domain(e, previous):
        return INVALID, None, None, None, None
    h, r, o = (_words(record[:160]), _words(record[160:320]),
               _words(record[320:800]))
    if not _canonical(h, r, o):
        return INVALID, None, None, None, None
    if not _context(e, h):
        return STALE, None, None, None, None
    return OK, e, h, r, o


def _invoke245(payload: bytes, staged: bytearray,
               provider: Provider) -> tuple[int, bytearray]:
    """Abstract dependency boundary; no callback is supplied or run in this draft."""
    reply = provider(payload, bytes(staged[320:800]), bytes(staged[800:2216]))
    if (type(reply.status) is not int or not 0 <= reply.status <= MAX or
            type(reply.owner480) is not bytes or len(reply.owner480) != 480 or
            type(reply.private1416) is not bytes or len(reply.private1416) != 1416):
        raise ValueError("provider reply violates the abstract byte-record interface")
    staged[320:800] = reply.owner480
    staged[800:2216] = reply.private1416
    return reply.status, staged


def initialize(config256: bytes, record800: bytes, work2216: bytes,
               provider_init: Provider) -> Result:
    _bytes_only(config256, record800, work2216)
    if (len(config256) != 256 or len(record800) != 800 or
            len(work2216) != 2216):
        return _result(INVALID, record800, work2216, "shape")
    p, c = _words(config256[:64]), _words(config256[64:160])
    if (p[0] != 1 or p[1] == 0 or p[2] == 0 or p[3] == 0 or
            p[5] != 1 or p[7] != 0 or not 2 <= p[6] <= 32 or
            c[3] != p[4] or c[4] == c[5] or
            c[4] >= p[6] or c[5] >= p[6] or c[6] not in (0, 1) or
            (c[7] & 31) != c[4 + c[6]]):
        return _result(INVALID, record800, work2216, "outer-config")
    if any(record800):
        return _result(CLOSED, record800, work2216, "nonzero-constructor-target")
    staged = bytearray(bytes(800) + work2216[800:2216])
    h = [1, IDLE, p[1], p[2], p[3], p[4]] + [0] * 12 + [1, p[6]]
    staged[:160] = _pack(h)
    code, staged = _invoke245(config256[64:256], staged, provider_init)
    entries = ("native_task_accounting_supplied_interval_init",)
    if code != 0:
        return _result(code, record800, bytes(staged),
                       "provider-init-nonzero", entries)
    # HIA must copy public bytes[8,800), then version[0,8) last.
    return _result(OK, bytes(staged[:800]), bytes(staged),
                   "initialized-IDLE", entries, changed=True)


def capture(capture224: bytes, record800: bytes, work2216: bytes,
            provider_advance: Provider) -> Result:
    code, e, h, retained, o = _common(capture224, record800, work2216, 224, True)
    if code != 0:
        return _result(code, record800, work2216, "common")
    last, previous = h[6], e[5]
    request_bytes = capture224[64:224]
    if last > 0 and previous == last - 1:
        if e[6] == h[7] and request_bytes == record800[160:320]:
            return _result(OK, record800, work2216, "exact-capture-replay")
        return _result(STALE, record800, work2216, "conflicting-capture-replay")
    if previous != last:
        return _result(STALE, record800, work2216, "capture-ordinal")
    if h[1] not in (IDLE, ACCOUNTED):
        return _result(BUSY, record800, work2216, "unresolved-capture")
    if last == MAX:
        return _result(EXHAUSTED, record800, work2216, "capture-ordinal-exhausted")
    r = _words(request_bytes)
    if e[6] != o[10] or r[4] != o[10]:
        return _result(STALE, record800, work2216, "fresh-event-cursor")
    if not _packed(r[7], r[15], r[6], r[14], (o[4], o[5])):
        return _result(INVALID, record800, work2216, "fresh-packed-transition")
    staged = bytearray(record800 + work2216[800:2216])
    code, staged = _invoke245(request_bytes, staged, provider_advance)
    entries = ("native_task_accounting_supplied_interval_advance",)
    if code != 0:
        return _result(code, record800, bytes(staged),
                       "preflight-provider-nonzero", entries)
    staged[320:800] = record800[320:800]  # discard prospective accounting owner
    staged[160:320] = request_bytes
    h[6], h[7] = last + 1, o[10]
    h[8:18] = [0] * 10
    h[1] = CAPTURED
    staged[:160] = _pack(h)
    # HIA publishes header/request with phase last; committed480 is untouched.
    return _result(OK, bytes(staged[:800]), bytes(staged),
                   "captured-only-private-preflight", entries, changed=True)


def observe(receipt112: bytes, record800: bytes, work2216: bytes) -> Result:
    code, e, h, r, o = _common(receipt112, record800, work2216, 112)
    if code != 0:
        return _result(code, record800, work2216, "common")
    if h[1] == IDLE:
        return _result(INCOMPLETE, record800, work2216, "no-retained-capture")
    if e[5] != h[6] or e[6] != h[7]:
        return _result(STALE, record800, work2216, "retained-capture-identity")
    before, after, raw, seen, eoi_raw, terminal = _words(receipt112[64:112])
    if not _receipt_data(before, after, raw, seen, eoi_raw, terminal,
                         (o[4], o[5])):
        return _result(INVALID, record800, work2216, "malformed-supplied-receipt")
    expected_raw = 0 if r[6] != r[14] else 64
    if (before, after, raw) != (r[7], r[15], expected_raw):
        return _result(STALE, record800, work2216, "other-valid-scheduler-decision")
    if h[1] == CAPTURED:
        h[9:17] = [before, after, 1 if raw == 0 else 2, raw,
                   seen, eoi_raw, seen, terminal]
        h[1] = PENDING
        return _result(OK, _pack(h) + record800[160:800], work2216,
                       "accepted-receipt-PENDING", changed=True)
    if (seen, eoi_raw, terminal) == (h[13], h[14], h[16]):
        return _result(OK, record800, work2216, "exact-observation-replay")
    if h[13] == 0 and seen == 1:
        h[13], h[14], h[15], h[16] = 1, eoi_raw, 1, terminal
        return _result(OK, _pack(h) + record800[160:800], work2216,
                       "EOI-metadata-enrichment", changed=True)
    return _result(STALE, record800, work2216, "EOI-regression-or-conflict")


def account(query64: bytes, record800: bytes, work2216: bytes,
            provider_advance: Provider) -> Result:
    code, e, h, r, o = _common(query64, record800, work2216, 64)
    if code != 0:
        return _result(code, record800, work2216, "common")
    if h[1] == IDLE:
        return _result(INCOMPLETE, record800, work2216, "no-retained-capture")
    if e[5] != h[6] or e[6] != h[7]:
        return _result(STALE, record800, work2216, "retained-capture-identity")
    if h[1] == CAPTURED:
        return _result(INCOMPLETE, record800, work2216, "receipt-not-observed")
    if h[1] == ACCOUNTED:
        return _result(OK, record800, work2216, "exact-account-replay")
    staged = bytearray(record800 + work2216[800:2216])
    code, staged = _invoke245(bytes(staged[160:320]), staged, provider_advance)
    entries = ("native_task_accounting_supplied_interval_advance",)
    if code != 0:
        return _result(code, record800, bytes(staged),
                       "account-provider-nonzero", entries)
    h[8], h[17], h[1] = h[7] + 1, r[13], ACCOUNTED
    staged[:160] = _pack(h)
    # HIA publishes owner/accounted fields first, ACCOUNTED phase last.
    return _result(OK, bytes(staged[:800]), bytes(staged),
                   "one-public-event-ACCOUNTED", entries, changed=True, event=True)


# The following fixtures declare byte-record poststates. They do not execute,
# import, or independently qualify source245, source229, source188, or source198.
# Their private1416 bytes are explicit synthetic fixture data, never a promised
# representation of those providers' actual scratch buffers.
def _need(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _replace_word(raw: bytes, index: int, value: int) -> bytes:
    data = bytearray(raw)
    data[index * 8:index * 8 + 8] = value.to_bytes(8, "little")
    return bytes(data)


def _fixture_owner(seq0: int = 0, seq1: int = 0, stamp: int = 19,
                   member: int = 0, klass: int = 0,
                   slots: tuple[int, int] = (1, 2),
                   packed: int | None = None) -> bytes:
    _need(seq0 + seq1 <= MAX, "fixture sequence sum")
    if packed is None:
        packed = slots[member]
    head = [1, 0xC10C, 0xE001, 3, slots[0], slots[1],
            member, packed, klass, stamp, seq0 + seq1, 1]
    descriptor = [1, 31, 0xA101, 12, 1, 0, 2, 0]
    leaves = []
    for tid, inc, seq in ((31, 0xB102, seq0), (32, 0xB103, seq1)):
        numeric = ([11, 13, 17, 19, 23, 29, 31, 37, 41, 43]
                   if seq else [0] * 10)
        leaves += [1, 1, tid, inc, 31, 0xA101, seq, 12, 1, 0] + numeric
    return _pack(head + descriptor + leaves)


def _fixture_config(owner: bytes) -> bytes:
    o = _words(owner)
    p = [1, 0xD201, 0xD202, 0xD203, o[3], 1, 32, 0]
    group = [1, 31, 0xA101, 12, 1, 0, 0xB102, 32, 0xB103, 0, 0, 0]
    return _pack(p + o[:12] + group)


def _fixture_idle(owner: bytes) -> bytes:
    o = _words(owner)
    h = [1, IDLE, 0xD201, 0xD202, 0xD203, o[3]] + [0] * 12 + [1, 32]
    return _pack(h) + bytes(160) + owner


def _fixture_request(owner: bytes, next_member: int | None = None,
                     end: int | None = None, next_class: int = 1) -> bytes:
    o = _words(owner)
    current = o[6]
    nxt = 1 - current if next_member is None else next_member
    end = o[9] + 7 if end is None else end
    _need(end <= MAX, "fixture end stamp")
    base = 20 + current * 20
    after = o[7] if nxt == current else ((o[7] & (MAX ^ 31)) + 32) | o[4 + nxt]
    _need(after <= MAX, "fixture packed word")
    return _pack([1, o[1], o[2], o[3], o[10], o[9],
                  o[4 + current], o[7], o[8], o[base + 4], o[base + 5],
                  o[base + 2], o[base + 3], end, o[4 + nxt], after,
                  next_class, 1, o[base + 6], 1])


def _fixture_accepted_owner(owner: bytes, request: bytes) -> bytes:
    """Independent construction of one accepted245 arithmetic postcondition."""
    o, r = _words(owner), _words(request)
    old = 20 + 20 * o[6]
    _need(r[5] == o[9] and r[13] >= r[5], "fixture old/end stamp")
    _need(o[old + 6] < MAX - 1 and o[10] < MAX, "fixture nonwrapping event")
    elapsed = r[13] - r[5]
    old_class = o[8]
    o[old + 6] += 1
    o[old + 10 + old_class] = (o[old + 10 + old_class] + elapsed) & MAX
    o[old + 12] = (o[old + 12] + elapsed) & MAX
    o[6] = 0 if r[14] == o[4] else 1
    o[7], o[8], o[9], o[10] = r[15], r[16], r[13], o[10] + 1
    return _pack(o)


def _fixture_capture(before: bytes, request: bytes,
                     ordinal: int | None = None) -> bytes:
    h = _words(before[:160])
    h[1] = CAPTURED
    h[6] = h[6] + 1 if ordinal is None else ordinal
    h[7] = int.from_bytes(before[320 + 80:320 + 88], "little")
    h[8:18] = [0] * 10
    return _pack(h) + request + before[320:800]


def _fixture_pending(captured: bytes, seen: int = 0,
                     eoi_raw: int = 0) -> bytes:
    h, r = _words(captured[:160]), _words(captured[160:320])
    raw = 0 if r[6] != r[14] else 64
    terminal = 0 if not seen else raw if eoi_raw == 0 else 71
    h[1] = PENDING
    h[9:17] = [r[7], r[15], 1 if raw == 0 else 2, raw,
                seen, eoi_raw, seen, terminal]
    return _pack(h) + captured[160:800]


def _fixture_accounted(pending: bytes, after_owner: bytes) -> bytes:
    h, r = _words(pending[:160]), _words(pending[160:320])
    h[1], h[8], h[17] = ACCOUNTED, h[7] + 1, r[13]
    return _pack(h) + pending[160:320] + after_owner


def _fixture_envelope(record: bytes, ordinal: int | None = None,
                      before_token: int | None = None) -> bytes:
    h = _words(record[:160])
    return _pack([1, h[2], h[3], h[4], h[5],
                  h[6] if ordinal is None else ordinal,
                  h[7] if before_token is None else before_token, 0])


def _fixture_capture_input(record: bytes, request: bytes,
                           previous: int | None = None) -> bytes:
    h, o = _words(record[:160]), _words(record[320:800])
    return (_fixture_envelope(record, h[6] if previous is None else previous,
                              o[10]) + request)


def _fixture_receipt(record: bytes, seen: int = 0, eoi_raw: int = 0) -> bytes:
    r = _words(record[160:320])
    raw = 0 if r[6] != r[14] else 64
    terminal = 0 if not seen else raw if eoi_raw == 0 else 71
    return (_fixture_envelope(record) +
            _pack([r[7], r[15], raw, seen, eoi_raw, terminal]))


class _DeclaredProvider:
    """Strict, explicit fixture. This is not an execution of an old provider."""
    def __init__(self, expected_payload: bytes, expected_owner: bytes,
                 expected_private: bytes, status: int, after_owner: bytes,
                 marker: int = 0xA7):
        self.expected = (expected_payload, expected_owner, expected_private)
        self.reply = ProviderReply(status, after_owner, bytes([marker]) * 1416)
        self.calls = []

    def __call__(self, payload: bytes, owner: bytes, private: bytes) -> ProviderReply:
        self.calls.append({"input_hex": payload.hex(), "owner_before_hex": owner.hex(),
                           "private_before_hex": private.hex(),
                           "declared_status": self.reply.status,
                           "declared_owner_after_hex": self.reply.owner480.hex(),
                           "declared_private_after_hex": self.reply.private1416.hex()})
        _need((payload, owner, private) == self.expected,
              "reference called fixture with different byte views")
        return self.reply


class _ForbiddenProvider:
    def __init__(self):
        self.calls = []

    def __call__(self, payload: bytes, owner: bytes, private: bytes) -> ProviderReply:
        self.calls.append({"unexpected": True})
        raise AssertionError("this transition must not enter a provider fixture")


def _fixture_provider(payload: bytes, owner: bytes, work: bytes,
                      status: int = 0, after: bytes | None = None,
                      marker: int = 0xA7):
    if after is None:
        after = owner if status else _fixture_accepted_owner(owner, payload)
    return _DeclaredProvider(payload, owner, work[800:2216], status, after, marker)


class _Campaign:
    def __init__(self, output):
        import json
        import os
        self.json, self.os, self.output = json, os, output
        self.trace = (output / "model-records.jsonl").open("x", encoding="utf-8")
        self.journal = (output / "model-phase-journal.jsonl").open("x", encoding="utf-8")
        self.records, self.verified_indices, self.histories = [], [], {}
        self.attempts = self.returns = self.raw_records = self.verified = 0
        self.successes = self.refusals = self.fixture_calls = 0
        self.pending = None

    def _line(self, stream, value):
        stream.write(self.json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")
        stream.flush()
        self.os.fsync(stream.fileno())

    def _phase(self, name, index):
        self._line(self.journal, {"phase": name, "index": index,
                                 "attempts": self.attempts, "returns": self.returns,
                                 "raw_records": self.raw_records, "verified": self.verified})

    def call(self, name, operation, payload, record, work, expected_status,
             expected_record=None, provider=None, expected_provider_calls=0,
             event=False, history=None, seeded=False, synthetic=False):
        _need(self.attempts < 512, "bounded model entry count")
        sizes = {"initialize": 256, "capture": 224, "observe": 112, "account": 64}
        _need(len(payload) == sizes[operation] and len(record) == 800 and len(work) == 2216,
              "campaign uses exact ordinary byte-record lengths only")
        if history is not None and history in self.histories:
            last = self.histories[history]
            _need(last["record"] == record and last["work"] == work,
                  "history must continue full public and private byte values")
        prior_history = self.histories.get(history, {}) if history is not None else {}
        synthetic_dependency = prior_history.get("synthetic_control_seen", False)
        seeded_dependency = prior_history.get("numeric_seed_seen", False)
        provider = _ForbiddenProvider() if provider is None else provider
        index = self.attempts
        self.pending = {"index": index, "name": name, "operation": operation,
                        "input_hex": payload.hex(), "record_before_hex": record.hex(),
                        "work_before_hex": work.hex(), "returned": False}
        self._phase("ATTEMPT", index)
        self.attempts += 1
        functions = {"initialize": initialize, "capture": capture,
                     "observe": observe, "account": account}
        result = (functions[operation](payload, record, work) if operation == "observe"
                  else functions[operation](payload, record, work, provider))
        self.returns += 1
        self.fixture_calls += len(provider.calls)
        self.pending.update({"returned": True, "actual_status": result.status,
                             "record_after_hex": result.record800.hex(),
                             "work_after_hex": result.work2216.hex(),
                             "provider_fixture_records": provider.calls})
        self._phase("RETURN", index)
        row = dict(self.pending, expected_status=expected_status,
                   expected_record_hex=(record if expected_record is None else expected_record).hex(),
                   reference_reason=result.reason,
                   reference_provider_entries=list(result.reference_provider_entries),
                   expected_provider_calls=expected_provider_calls,
                   public_changed=result.public_changed,
                   accounting_event_committed=result.accounting_event_committed,
                   expected_accounting_event=event, history=history,
                   numeric_seeded_state=seeded, synthetic_provider_reply=synthetic,
                   synthetic_control_history_dependency=synthetic_dependency,
                   numeric_seed_history_dependency=seeded_dependency,
                   provider_private_bytes_are_declared_fixture_data=True,
                   original_provider_executed=False, native_executed=False)
        self._line(self.trace, row)
        self.raw_records += 1
        self.records.append(row)
        self._phase("RAW", index)
        _need(result.status == expected_status, name + ": full-u64 status")
        expected_record = record if expected_record is None else expected_record
        _need(result.record800 == expected_record, name + ": complete public800")
        _need(len(result.work2216) == 2216, name + ": private2216 length")
        _need(len(provider.calls) == expected_provider_calls, name + ": fixture entry count")
        _need(len(result.reference_provider_entries) == len(provider.calls),
              name + ": declared/reached fixture entries")
        _need(result.public_changed == (result.record800 != record),
              name + ": public change fact")
        _need(result.accounting_event_committed == event, name + ": exactly-once event fact")
        if result.status:
            _need(result.record800 == record, name + ": refusal public preservation")
        if not provider.calls:
            _need(result.work2216 == work, name + ": no-provider private preservation")
        self.verified += 1
        self.successes += int(result.status == 0)
        self.refusals += int(result.status != 0)
        self.verified_indices.append(index)
        self._phase("VERIFIED", index)
        if history is not None:
            self.histories[history] = {"record": result.record800, "work": result.work2216,
                                       "synthetic_control_seen": synthetic_dependency or synthetic,
                                       "numeric_seed_seen": seeded_dependency or seeded}
        self.pending = None
        return result.record800, result.work2216


    def close(self):
        self.trace.close()
        self.journal.close()

    def report(self, status, error, source_before, source_after, elapsed):
        return {"schema": "heptakernel.dispatch-receipt-pure-data-campaign.v1",
                "status": status, "error": error, "elapsed_seconds": elapsed,
                "attempts": self.attempts, "returns": self.returns,
                "raw_records": self.raw_records, "verified": self.verified,
                "verified_successes": self.successes, "verified_refusals": self.refusals,
                "reference_provider_fixture_entries": self.fixture_calls,
                "verified_indices": self.verified_indices, "pending": self.pending,
                "source_before": source_before, "source_after": source_after,
                "records": self.records,
                "history_final_values": {name: {"record_hex": value["record"].hex(),
                                               "work_hex": value["work"].hex(),
                                               "synthetic_control_seen": value["synthetic_control_seen"],
                                               "numeric_seed_seen": value["numeric_seed_seen"]}
                                         for name, value in self.histories.items()},
                "scope": {"reference_module_only": True,
                          "callback_replies_are_declared_data_fixtures": True,
                          "private_fixture_bytes_are_not_actual245_baseline": True,
                          "full_provider_semantics_qualified": False,
                          "original_provider_model_calls": 0, "old_selftests_called": 0,
                          "HIA_interpreted": False, "HIA_compiled": False,
                          "compiler_calls": 0, "decoder_calls": 0, "DSO_loads": 0,
                          "native_entries": 0, "scheduler_calls": 0, "EOI_calls": 0,
                          "ordinary_exact_shape_record_values_only": True,
                          "physical_pointer_or_address_ownership_qualified": False,
                          "shape_alias_permission_fault_controls": False,
                          "runtime_router_compiler_policy_changed": False,
                          "real_kernel_accounting_or_clock_qualified": False,
                          "mixed_non_CPU_producer_implemented": False,
                          "full_linux_acceptance": "HOLD"}}


def _fixture_accounted_seed(owner: bytes, ordinal: int = 7) -> bytes:
    """Explicit numeric seed, not an observed lifecycle or extra model call."""
    o = _words(owner)
    base = 20 + 20 * o[6]
    _need(o[base + 6] >= 2, "seed requires a positive prior leaf sequence")
    previous = list(o)
    previous[base + 6] -= 1
    previous[10] -= 1
    before_owner = _pack(previous)
    request = _fixture_request(before_owner, next_member=o[6],
                               end=o[9], next_class=o[8])
    captured = _fixture_capture(_fixture_idle(before_owner), request, ordinal)
    return _fixture_accounted(_fixture_pending(captured), owner)


def run_campaign(c):
    work0 = bytes(i % 251 for i in range(2216))
    owner0 = _fixture_owner()
    config0 = _fixture_config(owner0)
    idle0 = _fixture_idle(owner0)
    request0 = _fixture_request(owner0)
    cap0 = _fixture_capture(idle0, request0)
    pending0 = _fixture_pending(cap0)
    owner1 = _fixture_accepted_owner(owner0, request0)
    accounted0 = _fixture_accounted(pending0, owner1)

    # Constructor priority: only the explicitly listed wrapper domains are early.
    rec, work = c.call("lifecycle-init", "initialize", config0, bytes(800), work0, OK,
                       idle0, _fixture_provider(config0[64:], bytes(480), work0,
                                                after=owner0), 1,
                       history="full-lifecycle")
    occupied = bytes([0x67]) * 800
    c.call("constructor-occupied", "initialize", config0, occupied, work0, CLOSED)
    for field, value in ((0, 2), (1, 0), (2, 0), (8, 2), (10, 1), (11, 2)):
        bad = _replace_word(config0, 8 + field, value)
        c.call("occupied-bad245-domain-" + str(field), "initialize",
               bad, occupied, work0, CLOSED)
        c.call("zero-target-bad245-domain-" + str(field), "initialize",
               bad, bytes(800), work0, INVALID,
               provider=_fixture_provider(bad[64:], bytes(480), work0, INVALID),
               expected_provider_calls=1)
    for field, value in ((0, 2), (1, 0), (2, 0), (3, 0), (4, 4),
                         (5, 2), (6, 33), (7, 1),
                         (8 + 4, 2), (8 + 5, 32), (8 + 6, 2), (8 + 7, 7)):
        bad = _replace_word(config0, field, value)
        c.call("occupied-wrapper-config-domain-" + str(field), "initialize",
               bad, occupied, work0, INVALID)

    # One continuous public/work history: capture preview, refusal, single account,
    # post-account EOI enrichment, exact replay, and next capture clearing old metadata.
    capture_input0 = _fixture_capture_input(rec, request0)
    rec, work = c.call("lifecycle-capture", "capture", capture_input0, rec, work, OK,
                       cap0, _fixture_provider(request0, owner0, work, after=owner1),
                       1, history="full-lifecycle")
    rec, work = c.call("lifecycle-capture-replay", "capture", capture_input0,
                       rec, work, OK, history="full-lifecycle")
    query0 = _fixture_envelope(rec)
    rec, work = c.call("lifecycle-account-before-receipt", "account", query0,
                       rec, work, INCOMPLETE, history="full-lifecycle")
    bad_raw = _replace_word(_fixture_receipt(rec), 10, 71)
    rec, work = c.call("lifecycle-final71-is-not-decision", "observe", bad_raw,
                       rec, work, INVALID, history="full-lifecycle")
    fresh_busy = _fixture_capture_input(rec, request0)
    rec, work = c.call("lifecycle-new-capture-busy", "capture", fresh_busy,
                       rec, work, BUSY, history="full-lifecycle")
    rec, work = c.call("lifecycle-observe", "observe", _fixture_receipt(rec),
                       rec, work, OK, pending0, history="full-lifecycle")
    rec, work = c.call("lifecycle-pending-capture-replay", "capture", capture_input0,
                       rec, work, OK, history="full-lifecycle")
    rec, work = c.call("lifecycle-full-u64-provider-refusal", "account", query0,
                       rec, work, 1 << 32,
                       provider=_fixture_provider(request0, owner0, work, 1 << 32,
                                                   after=owner1, marker=0xC1),
                       expected_provider_calls=1, history="full-lifecycle",
                       synthetic=True)
    rec, work = c.call("lifecycle-account-retry-once", "account", query0,
                       rec, work, OK, accounted0,
                       _fixture_provider(request0, owner0, work, after=owner1),
                       1, event=True, history="full-lifecycle")


    rec, work = c.call("lifecycle-account-exact-replay", "account", query0,
                       rec, work, OK, history="full-lifecycle")
    rec, work = c.call("lifecycle-accounted-capture-replay", "capture", capture_input0,
                       rec, work, OK, history="full-lifecycle")
    enriched = rec
    for index, value in ((13, 1), (14, 8), (15, 1), (16, 71)):
        enriched = _replace_word(enriched, index, value)
    seen_receipt = _fixture_receipt(rec, 1, 8)
    rec, work = c.call("lifecycle-EOI-after-account", "observe", seen_receipt,
                       rec, work, OK, enriched, history="full-lifecycle")
    rec, work = c.call("lifecycle-EOI-exact-replay", "observe", seen_receipt,
                       rec, work, OK, history="full-lifecycle")
    rec, work = c.call("lifecycle-EOI-regression", "observe", _fixture_receipt(rec),
                       rec, work, STALE, history="full-lifecycle")
    rec, work = c.call("lifecycle-EOI-conflict", "observe", _fixture_receipt(rec, 1, 9),
                       rec, work, STALE, history="full-lifecycle")
    request1 = _fixture_request(owner1, next_member=0, end=35, next_class=0)
    cap1 = _fixture_capture(rec, request1)
    owner2 = _fixture_accepted_owner(owner1, request1)
    rec, work = c.call("lifecycle-next-capture-clears-ten-words", "capture",
                       _fixture_capture_input(rec, request1), rec, work, OK, cap1,
                       _fixture_provider(request1, owner1, work, after=owner2),
                       1, history="full-lifecycle")
    rec, work = c.call("lifecycle-old-query-after-new-capture", "account", query0,
                       rec, work, STALE, history="full-lifecycle")
    pend1 = _fixture_pending(rec, 1, 0)
    rec, work = c.call("lifecycle-second-observe-before-EOI-success", "observe",
                       _fixture_receipt(rec, 1, 0), rec, work, OK, pend1,
                       history="full-lifecycle")
    acc1 = _fixture_accounted(rec, owner2)
    rec, work = c.call("lifecycle-second-account", "account", _fixture_envelope(rec),
                       rec, work, OK, acc1,
                       _fixture_provider(request1, owner1, work, after=owner2),
                       1, event=True, history="full-lifecycle")


    # Replay and phase precedence over complete immutable record values.
    for label, state in (("CAPTURED", cap0), ("PENDING", pending0),
                         ("ACCOUNTED", accounted0)):
        replay = _fixture_envelope(state, 0, 0) + request0
        c.call("exact-replay-" + label, "capture", replay, state, work0, OK, seeded=True)
        c.call("conflicting-replay-" + label, "capture",
               _replace_word(replay, 8, 0), state, work0, STALE, seeded=True)
        maximum = _replace_word(state, 6, MAX)
        maximum_replay = _fixture_envelope(maximum, MAX - 1, 0) + request0
        c.call("ordinal-MAX-replay-" + label, "capture", maximum_replay,
               maximum, work0, OK, seeded=True)
        fresh = _fixture_capture_input(maximum, request0)
        c.call("ordinal-MAX-fresh-" + label, "capture", fresh, maximum, work0,
               EXHAUSTED if label == "ACCOUNTED" else BUSY, seeded=True)
    for label, state in (("CAPTURED", cap0), ("PENDING", pending0)):
        c.call("fresh-busy-" + label, "capture", _fixture_capture_input(state, request0),
               state, work0, BUSY, seeded=True)
    c.call("stale-previous-ordinal", "capture",
           _fixture_envelope(cap0, 9, 0) + request0, cap0, work0, STALE, seeded=True)
    cursor_and_transition = _replace_word(_fixture_capture_input(idle0, request0), 6, 5)
    cursor_and_transition = _replace_word(cursor_and_transition, 8 + 15, 7)
    c.call("cursor-STALE-before-packed-INVALID", "capture",
           cursor_and_transition, idle0, work0, STALE)

    idle_query = _fixture_envelope(idle0, 1, 0)
    c.call("IDLE-account-INCOMPLETE", "account", idle_query, idle0, work0, INCOMPLETE)
    c.call("IDLE-observe-INCOMPLETE-before-payload", "observe",
           idle_query + bytes(48), idle0, work0, INCOMPLETE)
    c.call("CAPTURED-account-INCOMPLETE", "account", _fixture_envelope(cap0),
           cap0, work0, INCOMPLETE, seeded=True)

    # Full-width envelope domains and in-domain stale tags.
    for operation, payload, state in (
            ("capture", _fixture_envelope(cap0, 0, 0) + request0, cap0),
            ("observe", _fixture_receipt(pending0), pending0),
            ("account", _fixture_envelope(pending0), pending0)):
        for field, value, status in ((0, 1 << 32, INVALID), (1, 0, INVALID),
                                     (2, 0, INVALID), (3, 0, INVALID),
                                     (7, 1, INVALID), (1, 1 << 63, STALE),
                                     (2, MAX, STALE), (3, 1 << 32, STALE),
                                     (4, (1 << 32) | 3, STALE),
                                     (5, 1 << 63, STALE), (6, MAX, STALE)):
            c.call("envelope-" + operation + "-" + str(field) + "-" + str(value),
                   operation, _replace_word(payload, field, value),
                   state, work0, status, seeded=True)
        if operation != "capture":
            c.call("zero-retained-ordinal-" + operation, operation,
                   _replace_word(payload, 5, 0), state, work0, INVALID, seeded=True)

    # Unsupported decision/EOI values never establish PENDING.
    for raw in (65, 67, 69, 70, 71, 1 << 32, MAX):
        c.call("unsupported-raw-" + str(raw), "observe",
               _replace_word(_fixture_receipt(cap0), 10, raw),
               cap0, work0, INVALID, seeded=True)
    for field, value in ((11, 2), (12, 1), (13, 71)):
        c.call("EOI-unseen-domain-" + str(field), "observe",
               _replace_word(_fixture_receipt(cap0), field, value),
               cap0, work0, INVALID, seeded=True)
    c.call("EOI-seen-zero-raw-wrong-final71", "observe",
           _replace_word(_fixture_receipt(cap0, 1, 0), 13, 71),
           cap0, work0, INVALID, seeded=True)
    other_valid = _fixture_envelope(cap0) + _pack([33, 66, 0, 0, 0, 0])
    c.call("other-valid-packed-decision-STALE", "observe", other_valid,
           cap0, work0, STALE, seeded=True)

    # Every reserved CAPTURED metadata word is independently rejected if nonzero.
    for field in range(8, 18):
        bad = _replace_word(cap0, field, 1 << 32)
        c.call("CAPTURED-metadata-zero-word-" + str(field), "account",
               _fixture_envelope(bad), bad, work0, INVALID, seeded=True)
    for field, value in ((8, 1), (15, 1), (17, 26)):
        bad = _replace_word(pending0, field, value)
        c.call("PENDING-canonical-word-" + str(field), "account",
               _fixture_envelope(bad), bad, work0, INVALID, seeded=True)
    wrong_owner = _replace_word(accounted0[320:], 10, 2)
    wrong_owner = _replace_word(wrong_owner, 26, 2)
    bad_accounted = accounted0[:320] + wrong_owner
    c.call("ACCOUNTED-owner-advanced-behind-receipt", "account",
           _fixture_envelope(bad_accounted), bad_accounted, work0, INVALID, seeded=True)
    seeded_owner = _fixture_owner(3, 7)
    seeded_accounted = _fixture_accounted_seed(seeded_owner)
    compensated_owner = _replace_word(seeded_owner, 26, 4)
    compensated_owner = _replace_word(compensated_owner, 46, 6)
    compensated = seeded_accounted[:320] + compensated_owner
    c.call("ACCOUNTED-selected-sequence-wrong-with-same-sum", "account",
           _fixture_envelope(compensated), compensated, work0, INVALID, seeded=True)
    advanced_idle = _fixture_idle(_fixture_owner(1, 0))
    c.call("IDLE-nonzero-token-invalid", "capture",
           _fixture_capture_input(advanced_idle, _fixture_request(advanced_idle[320:])),
           advanced_idle, work0, INVALID, seeded=True)


    # Revision4: initialization and owner-word domains stay unchanged.
    threshold = MAX - 31
    for prior in (threshold - 1, threshold, MAX):
        slot = prior & 31
        slots = (slot, 0 if slot else 1)
        own = _fixture_owner(slots=slots, packed=prior)
        cfg, idle = _fixture_config(own), _fixture_idle(own)
        c.call("packed-owner-init-" + str(prior), "initialize", cfg,
               bytes(800), work0, OK, idle,
               _fixture_provider(cfg[64:], bytes(480), work0, after=own), 1,
               seeded=True)
        req = _fixture_request(own, next_member=0)
        inp = _fixture_capture_input(idle, req)
        if prior < threshold:
            post = _fixture_accepted_owner(own, req)
            c.call("stay-threshold-minus-one", "capture", inp, idle, work0, OK,
                   _fixture_capture(idle, req),
                   _fixture_provider(req, own, work0, after=post), 1, seeded=True)
        else:
            c.call("stay-threshold-or-MAX-" + str(prior), "capture",
                   inp, idle, work0, INVALID, seeded=True)

    # Source-backed boundary: slots30/31, beforeMAX-33 can publish afterMAX.
    # ACCOUNTED and all three exact replays remain accepted; only a NEW
    # transition from that post-owner is rejected. This is a numeric model,
    # not an observed scheduler or EOI execution.
    for prior, slots in ((threshold - 1, (31, 0)), (MAX - 33, (30, 31))):
        own = _fixture_owner(slots=slots, packed=prior)
        idle = _fixture_idle(own)
        req = _fixture_request(own, next_member=1)
        post = _fixture_accepted_owner(own, req)
        name = "switch-into-final-generation-" + str(prior)
        capture_input = _fixture_capture_input(idle, req)
        cap = _fixture_capture(idle, req)
        rr, ww = c.call(name + "-capture", "capture", capture_input, idle, work0,
                        OK, cap, _fixture_provider(req, own, work0, after=post), 1,
                        history=name, seeded=True)
        pend = _fixture_pending(rr)
        retained_receipt = _fixture_receipt(rr)
        rr, ww = c.call(name + "-observe", "observe", retained_receipt,
                        rr, ww, OK, pend, history=name)
        query = _fixture_envelope(rr)
        acc = _fixture_accounted(rr, post)
        rr, ww = c.call(name + "-account", "account", query,
                        rr, ww, OK, acc,
                        _fixture_provider(req, own, ww, after=post), 1,
                        event=True, history=name)
        rr, ww = c.call(name + "-old-capture-replay", "capture", capture_input,
                        rr, ww, OK, history=name)
        rr, ww = c.call(name + "-old-observe-replay", "observe", retained_receipt,
                        rr, ww, OK, history=name)
        rr, ww = c.call(name + "-old-account-replay", "account", query,
                        rr, ww, OK, history=name)
        new_req = _fixture_request(post, next_member=1)
        rr, ww = c.call(name + "-new-stay-invalid", "capture",
                        _fixture_capture_input(rr, new_req), rr, ww, INVALID,
                        history=name)


    for stamp in (19, MAX):
        own = _fixture_owner(stamp=stamp)
        idle = _fixture_idle(own)
        req = _fixture_request(own, next_member=0, end=stamp, next_class=0)
        post = _fixture_accepted_owner(own, req)
        name = "zero-duration-" + str(stamp)
        cap = _fixture_capture(idle, req)
        rr, ww = c.call(name + "-capture", "capture", _fixture_capture_input(idle, req),
                        idle, work0, OK, cap,
                        _fixture_provider(req, own, work0, after=post), 1,
                        history=name, seeded=True)
        pend = _fixture_pending(rr, 1, 9)
        rr, ww = c.call(name + "-EOI71", "observe", _fixture_receipt(rr, 1, 9),
                        rr, ww, OK, pend, history=name)
        rr, ww = c.call(name + "-account-event", "account", _fixture_envelope(rr),
                        rr, ww, OK, _fixture_accounted(rr, post),
                        _fixture_provider(req, own, ww, after=post), 1,
                        event=True, history=name)

    for old_class in (0, 1):
        own = _fixture_owner(3, 7, stamp=MAX - 10, klass=old_class)
        own = _replace_word(own, 30 + old_class, MAX - 2)
        own = _replace_word(own, 32, MAX - 1)
        prior = _fixture_accounted_seed(own)
        req = _fixture_request(own, next_member=1, end=MAX - 4,
                               next_class=1 - old_class)
        post = _fixture_accepted_owner(own, req)
        name = "CPU-low64-wrap-old-class-" + str(old_class)
        cap = _fixture_capture(prior, req)
        rr, ww = c.call(name + "-capture", "capture", _fixture_capture_input(prior, req),
                        prior, work0, OK, cap,
                        _fixture_provider(req, own, work0, after=post), 1,
                        history=name, seeded=True)
        pend = _fixture_pending(rr)
        rr, ww = c.call(name + "-observe", "observe", _fixture_receipt(rr),
                        rr, ww, OK, pend, history=name)
        rr, ww = c.call(name + "-account", "account", _fixture_envelope(rr),
                        rr, ww, OK, _fixture_accounted(rr, post),
                        _fixture_provider(req, own, ww, after=post), 1,
                        event=True, history=name)

    for label, seq0, seq1 in (("global-token-MAX", MAX - 2, 2),
                              ("selected-leaf-reserved-MAX-minus-one", MAX - 1, 0)):
        own = _fixture_owner(seq0, seq1)
        prior = _fixture_accounted_seed(own)
        req = _fixture_request(own, next_member=0)
        c.call(label, "capture", _fixture_capture_input(prior, req),
               prior, work0, EXHAUSTED,
               provider=_fixture_provider(req, own, work0, EXHAUSTED),
               expected_provider_calls=1, seeded=True)
    for label, req, code in (
            ("regressing-stamp", _replace_word(request0, 13, 18), INVALID),
            ("wrong-membership-generation", _replace_word(request0, 17, (1 << 32) + 1), STALE),
            ("wrong-full-width-sequence", _replace_word(request0, 18, 1 << 32), STALE)):
        c.call(label, "capture", _fixture_capture_input(idle0, req),
               idle0, work0, code,
               provider=_fixture_provider(req, owner0, work0, code),
               expected_provider_calls=1)


    # Full-u64 synthetic replies are model controls, never observed245 returns.
    for code in (1 << 32, 71, MAX):
        for operation, payload, state, provider_input, before_owner, after_owner in (
                ("initialize", config0, bytes(800), config0[64:], bytes(480), owner0),
                ("capture", _fixture_capture_input(idle0, request0), idle0,
                 request0, owner0, owner1),
                ("account", _fixture_envelope(pending0), pending0,
                 request0, owner0, owner1)):
            c.call("synthetic-full-u64-" + operation + "-" + str(code),
                   operation, payload, state, work0, code,
                   provider=_fixture_provider(provider_input, before_owner, work0,
                                               code, after=after_owner, marker=0xD3),
                   expected_provider_calls=1, synthetic=True, seeded=operation == "account")

    for next_member in (0, 1):
        req = _fixture_request(owner0, next_member=next_member)
        cap = _fixture_capture(idle0, req)
        post = _fixture_accepted_owner(owner0, req)
        for eoi_raw in (0, 5, 1 << 63):
            name = "EOI-before-account-" + str(next_member) + "-" + str(eoi_raw)
            pend = _fixture_pending(cap, 1, eoi_raw)
            rr, ww = c.call(name + "-observe", "observe", _fixture_receipt(cap, 1, eoi_raw),
                            cap, work0, OK, pend, history=name, seeded=True)
            rr, ww = c.call(name + "-account", "account", _fixture_envelope(rr),
                            rr, ww, OK, _fixture_accounted(rr, post),
                            _fixture_provider(req, owner0, ww, after=post), 1,
                            event=True, history=name)


CONTRACT_SHA256 = "38fed324cf196e378a0b9e8d619a33134c7f112ceff3311dd2c5fa070f226fec"
# Static completion gates; never substituted into actual counters.
EXPECTED_INVENTORY = {"entries": 185, "successes": 59, "refusals": 126,
                      "provider_fixture_entries": 48, "histories": 13,
                      "history_entries": 58, "accounting_events": 14}


def main():
    import argparse
    import hashlib
    import json
    import os
    from pathlib import Path
    import resource
    import signal
    import sys
    import time
    import traceback

    parser = argparse.ArgumentParser(description="Receipt protocol pure-byte model only")
    parser.add_argument("--selftest", action="store_true", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--expected-source-sha256", required=True)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise RuntimeError("run with -I -S -B")
    if sys.version_info[:2] != (3, 12):
        raise RuntimeError("this reviewed command uses Python3.12")
    source = Path(__file__).resolve()
    original_source = source.read_bytes()
    original_contract = args.contract.read_bytes()
    if hashlib.sha256(original_source).hexdigest() != args.expected_source_sha256:
        raise RuntimeError("source bytes differ from reviewed command")
    if hashlib.sha256(original_contract).hexdigest() != CONTRACT_SHA256:
        raise RuntimeError("contract bytes differ from fixed revision4")
    args.output.mkdir(parents=True, exist_ok=False)

    def identity(path):
        raw = path.read_bytes()
        return {"path": str(path), "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

    def write_json(path, value):
        raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())

    blocked_events = []
    def audit(event, event_args):
        if (event == "subprocess.Popen" or event == "ctypes.dlopen" or
                event == "os.system" or event.startswith("os.exec") or
                event.startswith("os.spawn") or event in ("os.fork", "os.forkpty") or
                event.startswith("socket.")):
            blocked_events.append(event)
            raise RuntimeError("source-only model denied process/dlopen/network event: " + event)

    sys.addaudithook(audit)
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    before = {"oracle": identity(source), "contract": identity(args.contract)}
    write_json(args.output / "execution-start.json",
               {"schema": "heptakernel.dispatch-receipt-model-launch.v1",
                "argv": sys.argv, "stdin": "not read", "source_before": before,
                "python": identity(Path(sys.executable)), "python_version": sys.version,
                "uname": list(os.uname()), "address_space_limit_bytes": 256 * 1024 * 1024,
                "alarm_seconds": 120, "entry_limit": 512,
                "old_provider_import_or_execution": False,
                "original245_reference_identity_only":
                    {"bytes": 28461,
                     "sha256": "ba2b37200fb6635475a9605a0ba2b4e4e23c9de7d08dd0f24bce84e3cc150bfc",
                     "git_blob": "c7e637cee47f1fb32e57a828a1036c4bbfe60092",
                     "loaded": False}})

    def timeout_handler(signum, frame):
        raise TimeoutError("120-second pure-data model deadline")

    signal.signal(signal.SIGALRM, timeout_handler)
    start = time.monotonic()
    campaign = _Campaign(args.output)
    status, error = "PURE_DATA_MODEL_FAILED", None
    signal.alarm(120)
    try:
        run_campaign(campaign)
        _need(campaign.attempts == campaign.returns == campaign.raw_records == campaign.verified,
              "complete phase facts")
        _need(campaign.verified == EXPECTED_INVENTORY["entries"], "complete planned inventory")
        _need(campaign.successes == EXPECTED_INVENTORY["successes"] and
              campaign.refusals == EXPECTED_INVENTORY["refusals"], "planned dispositions")
        _need(campaign.fixture_calls == EXPECTED_INVENTORY["provider_fixture_entries"],
              "planned fixture entries")
        _need(len(campaign.histories) == EXPECTED_INVENTORY["histories"], "planned histories")
        _need(sum(r["history"] is not None for r in campaign.records) ==
              EXPECTED_INVENTORY["history_entries"], "planned history entries")
        _need(sum(r["accounting_event_committed"] for r in campaign.records) ==
              EXPECTED_INVENTORY["accounting_events"], "planned newly accounted events")
        _need(len({r["name"] for r in campaign.records}) == len(campaign.records),
              "case labels are unique")
        _need(campaign.successes + campaign.refusals == campaign.verified,
              "verified classification facts")
        _need(source.read_bytes() == original_source, "source bytes unchanged")
        _need(args.contract.read_bytes() == original_contract, "contract bytes unchanged")
        _need(not blocked_events, "no forbidden execution attempted")
        status = "PURE_DATA_MODEL_PASS"
    except BaseException as exc:
        error = {"type": type(exc).__name__, "message": str(exc),
                 "traceback": traceback.format_exc()}
        if isinstance(exc, TimeoutError):
            status = "PURE_DATA_MODEL_TIMEOUT"
    finally:
        signal.alarm(0)
        campaign.close()
    elapsed = time.monotonic() - start
    after = {"oracle": identity(source), "contract": identity(args.contract)}
    report = campaign.report(status, error, before, after, elapsed)
    report["blocked_events"] = blocked_events
    report["originals"] = {"raw_records": identity(args.output / "model-records.jsonl"),
                           "phase_journal": identity(args.output / "model-phase-journal.jsonl"),
                           "start": identity(args.output / "execution-start.json")}
    report["planned_inventory_from_source_only_reasoning"] = EXPECTED_INVENTORY
    report["planned_count_substituted_for_actual"] = False
    write_json(args.output / "pure-data-model-report.json", report)
    directory_fd = os.open(args.output, os.O_RDONLY)
    os.fsync(directory_fd)
    os.close(directory_fd)
    print(json.dumps({"status": status, "attempts": campaign.attempts,
                      "returns": campaign.returns, "raw_records": campaign.raw_records,
                      "verified": campaign.verified, "successes": campaign.successes,
                      "refusals": campaign.refusals,
                      "reference_fixture_entries": campaign.fixture_calls,
                      "elapsed_seconds": elapsed,
                      "report": identity(args.output / "pure-data-model-report.json"),
                      "native_entries": 0, "original_provider_model_calls": 0},
                     sort_keys=True))
    if error:
        sys.stderr.write(error["traceback"])
    return 0 if status == "PURE_DATA_MODEL_PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())










