#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model for the bounded default-frame authority.

This module executes no subject and interprets no HIA instructions. Hardware and
cleanup observations are ordinary supplied records; their provenance is outside
this model. Returned configured addresses are scalar values, never pointers.
"""
from __future__ import annotations
import hashlib
import struct

MASK = (1 << 64) - 1
CONFIG_MAGIC = 3544410161413375048
AUTHORITY_MAGIC = 3544415727690990664
LEDGER_MAGIC = 3544386011129792840
PLAN_MAGIC = 0x3130505754414948
CODE = 0x40000000
STACK_TOP = 0x40003000
DATA = 0x40004000
STATUS = DATA + 256
LIMIT = 64 * 1024 * 1024
SIZES = {
    'init': (256, 320, 1408),
    'capture': (160, 112, 1408),
    'dispatch': (1408, 4096),
    'cleanup_finish': (32, 1408),
    'wake': (1408, 4096),
    'selected_frame': (1408,),
    'legacy_finish': (160, 1408),
}
AUTHORITY_INDEX = dict(init=2, capture=2, dispatch=0, cleanup_finish=1,
                       wake=0, selected_frame=0, legacy_finish=1)
REGION_OFFSETS = (0, 8, 16, 24, 32, 48, 64, 80, 96)
REGION_SIZES = (1408, 122880, 122880, 32, 262144, 262144, 16384, 104, 4096)

def word(raw, offset):
    return struct.unpack_from('<Q', raw, offset)[0]

def put(raw, offset, value):
    struct.pack_into('<Q', raw, offset, value & MASK)

def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(int(v) & MASK for v in values))

def change(raw, offset, value):
    out = bytearray(raw)
    put(out, offset, value)
    return bytes(out)

def toggle(raw, offset, bit=1):
    out = bytearray(raw)
    out[offset] ^= bit
    return bytes(out)

def pattern(seed, name, size):
    return hashlib.shake_256(seed + name.encode()).digest(size)

def config_valid(c):
    if len(c) != 128:
        return False
    m, v, p, pi, ch, ci, pr, cr, ps, cs, pe, ce, data, status, lo, hi = struct.unpack('<16Q', c)
    return (m == CONFIG_MAGIC and v == 1 and 1 <= p <= 0x7fffffff
            and 1 <= ch <= 0x7fffffff and p != ch and pi != 0 and ci != 0
            and pr != cr and all(4096 <= r < LIMIT and r % 4096 == 0 for r in (pr, cr))
            and ps == cs == STACK_TOP and data == DATA and status == STATUS
            and lo == CODE and hi == CODE + 4096 and lo <= pe < hi and lo <= ce < hi)

def bindings_valid(b):
    if len(b) != 128:
        return False
    if (word(b, 88), word(b, 112), word(b, 120)) != (32, 1, 0):
        return False
    if any(word(b, hi) != (word(b, lo) + n) & MASK
           for lo, hi, n in ((32, 40, 262144), (48, 56, 262144), (64, 72, 16384))):
        return False
    if any(word(b, at) % 4096 for at in (8, 16, 96, 104)):
        return False
    if not 4096 <= word(b, 104) <= LIMIT - 4096:
        return False
    intervals = []
    for at, size in zip(REGION_OFFSETS, REGION_SIZES, strict=True):
        lo = word(b, at)
        hi = (lo + size) & MASK
        if lo % 16 or not (4096 <= lo < hi <= LIMIT):
            return False
        intervals.append((lo, hi))
    return all(a1 <= b0 or b1 <= a0
               for i, (a0, a1) in enumerate(intervals)
               for b0, b1 in intervals[i + 1:])

def frame_valid(f, top=STACK_TOP, *, syscall=False):
    if len(f) != 160:
        return False
    rip, cs, flags, rsp, ss = struct.unpack_from('<5Q', f, 120)
    return (cs == 67 and ss == 59 and CODE <= rip < CODE + 4096
            and top - 4096 <= rsp <= top and flags & 514 == 514
            and flags & ~2428887 == 0
            and (not syscall or (word(f, 96) == rip and word(f, 32) == flags)))

def phase_valid(a):
    serial, selected, armed, pointer, action = (word(a, k) for k in (16, 24, 40, 48, 56))
    parent, child = word(a, 232), word(a, 296)
    clean = armed == pointer == 0
    blocked = armed == 1 and pointer in (0, STATUS) and pointer == word(a, 400)
    parent_available = (parent in (1, 2) and clean) or (parent == 3 and blocked)
    current = ((selected == 0 and parent == 1 and child != 1)
               or (selected == 1 and child == 1 and parent != 1))
    settled_or_entry = action == selected or (serial >= 2 and action in (6, 8))
    ordinary = parent_available and child in (1, 2, 4, 5) and current and settled_or_entry
    waiting_parent = (parent == 2 and clean) or (parent == 3 and blocked)
    exiting_child = serial >= 2 and action == 3 and selected == 1 and child == 7 and waiting_parent
    exiting_parent = serial >= 2 and action == 3 and selected == 0 and parent == 7 and child == 5 and clean
    published = serial >= 2 and action == 4 and selected == 1 and child == 4 and waiting_parent
    stopped = serial >= 2 and action == 2 and selected == 2 and parent == 6 and child == 5 and clean
    return ordinary or exiting_child or exiting_parent or published or stopped

def authority_valid(a):
    if len(a) != 1408:
        return False
    if (word(a, 0), word(a, 8)) != (AUTHORITY_MAGIC, 1) or word(a, 16) == 0:
        return False
    c = a[64:192]
    if not config_valid(c) or not bindings_valid(a[1280:1408]) or not phase_valid(a):
        return False
    if not frame_valid(a[320:480], word(c, 64)) or not frame_valid(a[480:640], word(c, 72)):
        return False
    p, pi, ch, ci, pr, cr = (word(c, k) for k in (16, 24, 32, 40, 48, 56))
    parent = list(struct.unpack_from('<8Q', a, 192))
    child = list(struct.unpack_from('<8Q', a, 256))
    ps, cs = parent[5], child[5]
    if parent != [p, pi, p, 0, 0, ps, pr, 320]:
        return False
    if child != [ch, ci, ch, p, pi, cs, cr, 480]:
        return False
    ready = int(ps in (1, 2)) | (2 if cs in (1, 2) else 0)
    if word(a, 32) != ready:
        return False
    live = list(struct.unpack_from('<16Q', a, 640))
    if [live[i] for i in (0, 1, 3, 4, 5, 6, 7, 8, 9, 14)] != [
            LEDGER_MAGIC, 1, p, pi, p, ch, ci, p, pi, ch]:
        return False
    epoch, state, status, event, consumed, kind = (live[i] for i in (2, 10, 11, 12, 13, 15))
    if cs in (1, 2, 7):
        return (epoch, state, status, event, consumed, kind) == (1, 1, 0, 0, 0, 0)
    if status & ~0xff00 or kind not in (60, 231):
        return False
    if cs == 4:
        return (epoch, state, event, consumed) == (2, 2, 2, 0)
    if cs == 5:
        return (epoch, state, event, consumed) == (3, 3, 2, 3)
    return False

def hardware_valid(raw, h, a):
    slot = word(a, 24)
    expected = (1, 1, word(a, 240 + slot * 64), word(a, 1336), word(a, 1352),
                32, word(a, 1304), 0, 0, word(a, 1320) - 160, word(a, 1320) - 224)
    if tuple(word(h, i * 8) for i in range(11)) != expected:
        return False
    flags = word(h, 88)
    return (flags & 1536 == 0 and flags & 2 == 2
            and word(h, 96) == word(h, 104) == 0
            and frame_valid(raw, word(a, 128 + slot * 8), syscall=True))

def ledger_valid(live):
    if len(live) != 128:
        return False
    m, v, e, p, pi, pt, c, ci, cp, cpi, state, status, event, consumed, ct, kind = struct.unpack('<16Q', live)
    if not (m == LEDGER_MAGIC and v == 1 and e > 0 and 1 <= p <= 0x7fffffff
            and pi > 0 and pt == p and state in range(4)):
        return False
    if state == 0:
        return live[48:] == bytes(80)
    if not (1 <= c <= 0x7fffffff and c != p and ci > 0 and cp == p and cpi == pi and ct == c):
        return False
    if state == 1:
        return (status, event, consumed, kind) == (0, 0, 0, 0)
    if status & ~0xff00 or not 0 < event <= e or kind not in (60, 231):
        return False
    return consumed == 0 if state == 2 else event < consumed <= e

def disposition(q, live):
    if word(live, 80) in (0, 3) or (word(q, 32) == 1 and word(q, 40) != word(live, 48)):
        return 2
    if word(live, 80) == 2:
        return 3
    return 1 if word(q, 48) == 1 else 0

def wait_check(q, live):
    version, epoch, parent, inc, selector, pid, options, reserved = struct.unpack('<8Q', q)
    if version != 1 or reserved:
        return -22
    if not ((selector == 0 and pid == 0) or (selector == 1 and 1 <= pid <= 0x7fffffff)):
        return -22
    if options not in (0, 1):
        return -95
    if not ledger_valid(live):
        return -5
    if (epoch, parent, inc) != tuple(word(live, k) for k in (16, 24, 32)):
        return -11
    if disposition(q, live) == 3 and epoch == MASK:
        return -75
    return 0

def wait_plan(q, live):
    assert wait_check(q, live) == 0
    d = disposition(q, live)
    result = word(live, 48) if d == 3 else (-10 if d == 2 else 0)
    status = word(live, 88) if d == 3 else 0
    return (words(PLAN_MAGIC, 1, 64, 128, 288, d, result, status)
            + bytes(q) + bytes(live) + words(d == 3, d != 0, d == 3, 0))

def raw_normalize(q):
    version, epoch, parent, inc, raw_pid, raw_options, r0, r1 = struct.unpack('<8Q', q)
    if version != 1 or r0 or r1:
        return -22, None
    options = raw_options & 0xffffffff
    if options & ~0xe000000b:
        return -22, None
    low = raw_pid & 0xffffffff
    pid = low if low < 1 << 31 else low - (1 << 32)
    if pid == -(1 << 31):
        return -3, None
    if options not in (0, 1):
        return -95, None
    if pid == -1:
        selector, selected = 0, 0
    elif pid > 0:
        selector, selected = 1, pid
    else:
        return -95, None
    return 0, words(1, epoch, parent, inc, selector, selected, options, 0)

def _raw_provider(a, info):
    q = words(1, word(a, 656), word(a, 192), word(a, 200), word(a, 392), word(a, 408), 0, 0)
    a[768:832] = q
    info['model_import_path'].append('native_task_wait4_plan')
    result, canonical = raw_normalize(q)
    if result:
        return result & MASK
    a[832:896] = canonical
    a[896:904] = bytes(8)
    info['model_import_path'].append('native_task_wait_plan')
    result = wait_check(canonical, a[640:768])
    if not result:
        a[896:1184] = wait_plan(canonical, a[640:768])
    return result & MASK

def _consume(a, info):
    info['model_import_path'].append('native_task_wait_consume')
    plan, live = bytes(a[896:1184]), bytes(a[640:768])
    q = plan[64:128]
    result = wait_check(q, live)
    if result:
        return result & MASK
    if plan != wait_plan(q, live):
        return (-5) & MASK
    d = word(plan, 40)
    if d == 3:
        epoch = word(live, 16) + 1
        for at, value in ((656, epoch), (720, 3), (744, epoch)):
            put(a, at, value)
        info['logical_consumption'] = True
    a[1248:1280] = words(d, word(plan, 48), word(plan, 56), word(plan, 272))
    return 0

def _publish(a, nr, code, info):
    q = words(1, nr, word(a, 656), word(a, 256), word(a, 264), word(a, 192), word(a, 200), code)
    a[1184:1248] = q
    info['model_import_path'].append('native_task_normal_terminal_publish')
    live = a[640:768]
    if not ledger_valid(live):
        return (-5) & MASK
    if (word(q, 16), word(q, 24), word(q, 32), word(q, 40), word(q, 48)) != tuple(
            word(live, k) for k in (16, 48, 56, 24, 32)):
        return (-11) & MASK
    if word(live, 80) != 1:
        return (-114) & MASK
    if word(live, 16) == MASK:
        return (-75) & MASK
    epoch, status = word(live, 16) + 1, (code & 255) << 8
    for at, value in ((656, epoch), (720, 2), (728, status), (736, epoch), (744, 0), (760, nr)):
        put(a, at, value)
    a[1248:1280] = words(word(live, 48), status, epoch, nr)
    info['logical_publication'] = True
    return 0

def _select(a, slot):
    previous = word(a, 24)
    if previous != slot and word(a, 232 + previous * 64) == 1:
        put(a, 232 + previous * 64, 2)
    put(a, 232 + slot * 64, 1)
    put(a, 24, slot)
    put(a, 56, slot)
    put(a, 32, int(word(a, 232) in (1, 2)) | (2 if word(a, 296) in (1, 2) else 0))
    return slot

def _return(a, value):
    slot = word(a, 24)
    put(a, 432 + slot * 160, value)
    put(a, 56, slot)
    return slot

def _refusal(status):
    return status if status & (1 << 63) else (-5) & MASK

def _wait(a, page, waking, info):
    result = _raw_provider(a, info)
    if result:
        return _refusal(result) if waking else _return(a, _refusal(result))
    pointer, usage = word(a, 400), word(a, 360)
    if pointer not in (0, STATUS) or usage:
        return (-95) & MASK if waking else _return(a, -95)
    d = word(a, 936)
    info['wait_disposition'] = d
    if d == 0:
        if waking or word(a, 296) != 2:
            return (-5) & MASK
        put(a, 232, 3)
        put(a, 40, 1)
        put(a, 48, pointer)
        info['parent_continuation_armed'] = True
        return _select(a, 1)
    result = _consume(a, info)
    if result:
        return _refusal(result)
    if d == 3:
        put(a, 296, 5)
    if word(a, 1272) == 1 and pointer:
        page[256:260] = struct.pack('<I', word(a, 1264) & 0xffffffff)
        info['status_bytes_written'] = 4
    put(a, 432, word(a, 1256))
    put(a, 40, 0)
    put(a, 48, 0)
    if waking:
        put(a, 232, 2)
        info['logical_wake'] = True
    return _select(a, 0)

def initialize(config, frames):
    """Construct a model state, never an actual current-task authority."""
    assert len(config) == 256 and len(frames) == 320
    assert config_valid(config[:128]) and bindings_valid(config[128:])
    assert all(frame_valid(frames[i:i + 160]) for i in (0, 160))
    assert (word(frames, 120), word(frames, 280)) == (word(config, 80), word(config, 88))
    p, pi, c, ci, pr, cr = (word(config, k) for k in (16, 24, 32, 40, 48, 56))
    a = bytearray(1408)
    a[:64] = words(AUTHORITY_MAGIC, 1, 1, 0, 3, 0, 0, 0)
    a[64:192] = config[:128]
    a[192:256] = words(p, pi, p, 0, 0, 1, pr, 320)
    a[256:320] = words(c, ci, c, p, pi, 2, cr, 480)
    a[320:640] = frames
    a[640:768] = words(LEDGER_MAGIC, 1, 1, p, pi, p, c, ci, p, pi, 1, 0, 0, 0, c, 0)
    a[1280:1408] = config[128:]
    assert authority_valid(a)
    return bytes(a)

def predict(entry, before, lengths=None, *, bridge=0):
    """Return exact u64 result and every full allocated payload, including tails."""
    sizes = SIZES[entry]
    lengths = tuple(sizes if lengths is None else lengths)
    assert len(before) == len(sizes) == len(lengths)
    assert 0 <= bridge <= 0xffffffff
    assert all(0 <= n and len(b) >= max(size, n) for b, size, n in zip(before, sizes, lengths, strict=True))
    info = dict(model_import_path=[], logical_publication=False, logical_consumption=False,
                logical_wake=False, parent_continuation_armed=False, status_bytes_written=0,
                wait_disposition=None, shape_refusal=False)
    after = [bytearray(b) for b in before]
    def finish(value):
        return value & MASK, tuple(bytes(b) for b in after), info
    if lengths != sizes:
        info['shape_refusal'] = True
        return finish(-22)
    at = AUTHORITY_INDEX[entry]
    a = bytearray(after[at][:1408])
    def publish(value):
        after[at][:1408] = a
        return finish(value)
    if entry == 'init':
        c, frames = after[0][:256], after[1][:320]
        if any(a) or not bindings_valid(c[128:]):
            return finish(-5)
        if (not config_valid(c[:128]) or not frame_valid(frames[:160], word(c, 64))
                or not frame_valid(frames[160:], word(c, 72))
                or (word(frames, 120), word(frames, 280)) != (word(c, 80), word(c, 88))):
            return finish(-5)
        after[at][:1408] = initialize(c, frames)
        return finish(0)
    if not authority_valid(a):
        return finish(-5)
    selected, phase = word(a, 24), word(a, 56)
    if entry == 'selected_frame':
        return finish(word(a, 1280) + 320 + selected * 160) if selected < 2 and phase == selected else finish(-11)
    if entry == 'capture':
        if selected >= 2 or phase != selected:
            return finish(-5)
        if word(a, 16) == MASK:
            return finish(-75)
        if not hardware_valid(after[0][:160], after[1][:112], a):
            return finish(-5)
        put(a, 16, word(a, 16) + 1)
        a[320 + selected * 160:480 + selected * 160] = after[0][:160]
        put(a, 56, 6)
        return publish(0)
    if entry == 'legacy_finish':
        if phase != 8:
            return finish(-5)
        if bridge:
            return finish(bridge)
        raw = after[0][:160]
        saved = a[320 + selected * 160:480 + selected * 160]
        if raw[:112] != saved[:112] or raw[120:] != saved[120:]:
            return finish(-5)
        _return(a, word(raw, 112))
        return publish(0)
    if entry == 'cleanup_finish':
        if phase != 3:
            return finish(-5)
        nr = word(a, 432 + selected * 160) & 0xffffffff
        code = word(a, 392 + selected * 160)
        if bridge != 16 or nr not in (60, 231) or after[0][:32] != words(1, code & 255, nr, 0):
            return finish(-5)
        if selected == 1:
            result = _publish(a, nr, code, info)
            if result:
                return publish(_refusal(result))
            put(a, 296, 4)
            put(a, 56, 4)
        else:
            for offset, value in ((232, 6), (24, 2), (32, 0), (56, 2)):
                put(a, offset, value)
        return publish(0)
    page = after[1]
    if entry == 'wake':
        if phase != 4:
            return finish(-5)
        result = _wait(a, page, True, info) if word(a, 40) == 1 else _select(a, 0)
        return publish(result)
    assert entry == 'dispatch'
    if phase != 6:
        return finish(-5)
    nr = word(a, 432 + selected * 160) & 0xffffffff
    if nr in (60, 231):
        if selected == 0 and word(a, 296) != 5:
            _return(a, -95)
        else:
            put(a, 232 + selected * 64, 7)
            put(a, 32, word(a, 32) & ~(1 << selected))
            put(a, 56, 3)
        result = 0
    elif nr == 61:
        result = _wait(a, page, False, info) if selected == 0 else _return(a, -95)
    elif nr == 24:
        _return(a, 0)
        other = selected ^ 1
        result = _select(a, other if word(a, 232 + other * 64) == 2 else selected)
    elif nr in (39, 186):
        result = _return(a, word(a, 192 + selected * 64))
    elif nr == 110:
        result = _return(a, word(a, 216 + selected * 64))
    else:
        put(a, 56, 8)
        result = 8
    return publish(0 if result <= 3 or result == 8 else result)
