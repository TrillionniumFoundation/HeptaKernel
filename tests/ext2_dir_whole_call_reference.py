# SPDX-License-Identifier: GPL-2.0-only
"""Independent whole-call model; no HIA author or native artifact supplies results."""
from __future__ import annotations
import struct
from pathlib import Path
import ext2_dir_owned_copyout_reference as base
import ext2_dir_owned_field_plan_v2_reference as fields
enumeration = base.enumeration
MASK, OUTER = (1 << 64) - 1, 80640
MAGIC = int.from_bytes(b'DIRALL01', 'little')
get, put, words = base.get, base.put, base.words
BEGIN, COPY = 'native_ext2_dir_whole_call_begin', 'native_ext2_dir_whole_call_copy'
usercopy = base.usercopy
physical_pages, raw_frame, owner_fixture = base.physical_pages, base.raw_frame, base.owner_fixture
pattern, read_virtual, saved_frame = base.pattern, base.read_virtual, base.saved_frame
control_get, control_put, control_phase = base.control_get, base.control_put, base.control_phase
SAVED, RAW_SNAPSHOT, STAGE, CONTROL = base.SAVED, base.RAW_SNAPSHOT, base.STAGE, base.CONTROL
COMPLETE, NEED_PROBE, NEED_REPLAY, STOP, DONE = 0, 1, 2, 3, 4

def source_paths():
    return sorted(set(base.source_paths()) | {Path(__file__).resolve(), Path(fields.__file__).resolve()})

def outer(system, at): return get(system, OUTER + at)

def signed_count(raw):
    return max(0, struct.unpack('<i', struct.pack('<I', get(raw, 88) & 0xffffffff))[0])

def format_valid(system):
    return (outer(system, 0) == MAGIC and outer(system, 8) == 1 and outer(system, 16) in (1, 2, 3)
            and outer(system, 24) <= 0x7fffffff and outer(system, 32) <= outer(system, 24)
            and not any(system[OUTER + 96:OUTER + 128]))

def bound(raw, system):
    total, count, last, length = (outer(system, at) for at in (32, 40, 48, 56))
    address, sequence, batches = get(raw, 80), outer(system, 80), outer(system, 72)
    geometry = (total == count == last == length == 0) or (
        0 < total and 0 < count <= total and 24 <= length <= 280 and length % 8 == 0 and length <= total
        and address + total <= MASK and last + length <= MASK and address + total == last + length and last >= address)
    return (format_valid(system) and outer(system, 16) == 1 and outer(system, 24) == signed_count(raw)
            and geometry and total % 8 == 0 and sequence > 0 and sequence + batches <= MASK
            and sequence + batches == base.control_get(system, 'sequence') and outer(system, 88) == 0)

def normalized_request(raw, system):
    request = bytearray(base.saved_frame(raw)); put(request, 0, 217)
    put(request, 32, get(raw, 80) + outer(system, 32))
    put(request, 40, min(4096, outer(system, 24) - outer(system, 32)))
    return bytes(request)

def begin(raw, system, owner):
    def refused(code): return code & MASK, raw, system, owner
    if tuple(map(len, (raw, system, owner))) != (160, 122880, 1336192): return refused(-22)
    if any(system[OUTER:OUTER + 128]):
        if not format_valid(system): return refused(-22)
        if outer(system, 16) != 2: return refused(-16)
    status, raw, system, owner = base.begin(raw, system, owner)
    if status != 1: return status, raw, system, owner
    s, o = bytearray(system), bytearray(owner); s[OUTER:OUTER + 128] = bytes(128)
    put(s, OUTER, MAGIC, 1, 1, signed_count(raw)); put(s, OUTER + 80, base.control_get(s, 'sequence'))
    o[:128] = normalized_request(raw, s)
    return 1, raw, bytes(s), bytes(o)

def request_binding(raw, system, owner):
    return (raw == system[base.RAW_SNAPSHOT:base.RAW_SNAPSHOT + 160]
            and base.saved_frame(raw) == system[base.SAVED:base.SAVED + 128]
            and owner[:128] == normalized_request(raw, system)
            and owner[:128] == owner[enumeration.PROTOCOL + 192:enumeration.PROTOCOL + 320]
            and enumeration.protocol(owner) not in ('INVALID', 'FRESH')
            and enumeration.pget(owner, 'sequence') == base.control_get(system, 'sequence'))

def copy(raw, system, owner, memory, *, overrides=()):
    def refused(code): return code & MASK, raw, system, owner, dict(memory), []
    if tuple(map(len, (raw, system, owner))) != (160, 122880, 1336192): return refused(-22)
    if not bound(raw, system): return refused(-22)
    if any(system[base.PROCESS:base.PROCESS + 32]): return refused(-16)
    phase = base.control_phase(system)
    if phase in ('INVALID', 'FRESH'): return refused(-22)
    if phase not in (base.WAIT_PROBE, base.WAIT_REPLAY): return refused(-16)
    if not request_binding(raw, system, owner): return refused(-22)
    s, o, pages, events = bytearray(system), bytearray(owner), dict(memory), []
    def result(action): return action, raw, bytes(s), bytes(o), pages, events
    def fatal(reason, status):
        put(s, OUTER + 16, 3)
        base.control_put(s, phase=base.FATAL, linux_result=-5, fatal_reason=reason, last_operation=status)
        return result(3)
    def publish(value):
        value &= MASK
        s[base.ADAPTER:base.ADAPTER + 16] = words(1, value)
        published = bytearray(raw); put(published, 112, value)
        base.control_put(s, phase=base.DONE, linux_result=value)
        put(s, OUTER + 16, 2); put(s, OUTER + 88, value)
        events.append(dict(operation='publication', result=value))
        return 0, bytes(published), bytes(s), bytes(o), pages, events
    def final_patch():
        nonlocal pages
        if not outer(s, 32): return publish(-14)
        if outer(s, 48) + 16 > 1 << 47: return publish(-14)
        base.control_put(s, phase=base.COPYING)
        classification, pages, observed, status, reason = base._transfer(s, pages, outer(s, 48) + 8,
            words(outer(s, 64)), True, outer(s, 40) - 1, 'final_d_off', overrides)
        events.extend(observed)
        if classification == 'FATAL': return fatal(reason, status)
        return publish(outer(s, 32) if classification == 'OK' else -14)
    def replay(fault):
        completed = base.control_get(s, 'completed_bytes')
        base.control_put(s, phase=base.WAIT_REPLAY, copy_fault=int(fault))
        enumeration.pput(o, completed_bytes=completed, copy_fault=int(fault))
        return result(2)
    enum_phase = enumeration.protocol(owner)
    if enum_phase == enumeration.FATAL: return fatal(1, enumeration.pget(owner, 'linux_result'))
    if phase == base.WAIT_REPLAY:
        if enum_phase != enumeration.DONE: return refused(-16)
        if not base._pending(owner, system) or not base._committed(owner, system): return fatal(6, -5)
        local, total = base.control_get(s, 'completed_bytes'), outer(s, 32)
        if local > outer(s, 24) - total: return fatal(6, -5)
        put(s, OUTER + 32, total + local)
        put(s, OUTER + 40, outer(s, 40) + base.control_get(s, 'completed_records'))
        put(s, OUTER + 64, enumeration.pget(owner, 'replay_cursor'))
        if local:
            last = base.control_get(s, 'last_record_start'); put(s, OUTER + 48, get(owner, 32) + last, local - last)
        if base.control_get(s, 'copy_fault') or outer(s, 32) == outer(s, 24): return final_patch()
        sequence = base.control_get(s, 'sequence')
        if sequence == MASK: return fatal(8, -75)
        put(s, OUTER + 72, outer(s, 72) + 1)
        s[base.CONTROL:base.CONTROL + 128] = bytes(128)
        base.control_put(s, magic=base.MAGIC, version=1, phase=base.WAIT_PROBE, sequence=sequence + 1)
        o[:128] = normalized_request(raw, s)
        return result(1)
    if any(base.control_get(system, name) for name in base.CONTROL_FIELDS
           if name not in ('magic', 'version', 'phase', 'sequence')): return refused(-22)
    if enum_phase == enumeration.DONE:
        value = enumeration.pget(owner, 'candidate_result')
        if 0 < value < 1 << 63: return refused(-22)
        index = enumeration.pget(owner, 'ofd_index'); cursor, generation = enumeration.at_index(owner, index)
        if (enumeration.pget(owner, 'linux_result') != value
            or any(enumeration.pget(owner, name) for name in ('completed_bytes', 'copy_fault', 'expected_cursor',
                   'replay_result', 'replay_cursor', 'fatal_reason', 'emitted_record_count', 'first_live_cursor'))
            or enumeration.pget(owner, 'raw_original_count') != get(owner, 40)
            or (cursor, generation) != (enumeration.pget(owner, 'candidate_cursor'), enumeration.pget(owner, 'candidate_generation'))
            or not base._authority(owner, system, cursor, index != MASK)): return refused(-22)
        put(s, OUTER + 64, cursor)
        return final_patch() if outer(s, 32) else publish(value)
    if enum_phase != enumeration.READY: return refused(-16)
    records = base.candidate(owner)
    if (records is None or any(enumeration.pget(owner, name) for name in ('completed_bytes', 'copy_fault', 'expected_cursor',
        'replay_result', 'replay_cursor', 'linux_result', 'fatal_reason'))
        or not base._authority(owner, system, enumeration.pget(owner, 'original_cursor'), False)
        or enumeration.selected(owner)[1:] != (enumeration.pget(owner, 'original_cursor'), enumeration.pget(owner, 'original_generation'))):
        return refused(-22)
    base.control_put(s, phase=base.COPYING)
    for index, record in enumerate(records):
        completed = base.control_get(s, 'completed_bytes'); global_index = outer(s, 40) + index
        base.control_put(s, record_index=index, record_start=completed, field_index=0)
        request = bytearray(s[base.FIELD_PLAN:base.FIELD_PLAN + 320])
        put(request, 0, index, enumeration.pget(owner, 'candidate_result'), len(records),
            enumeration.pget(owner, 'first_live_cursor'), get(owner, 32), outer(s, 48), outer(s, 56), int(outer(s, 32) > 0))
        status, plan = fields.oracle(owner[enumeration.STAGE:enumeration.STAGE + 4096],
            owner[enumeration.SLOTS:enumeration.SLOTS + 264192], bytes(request))
        injected = base._override(overrides, global_index, 'field_plan', 'field_plan')
        if injected: status, plan = injected['status'] & MASK, bytes(request)
        s[base.FIELD_PLAN:base.FIELD_PLAN + 320] = plan; base.control_put(s, last_operation=status)
        events.append(dict(operation='field_plan', record=global_index, status=status, plan=plan))
        if status == (-14) & MASK: return replay(True)
        if status: return fatal(2, status)
        for field_index, name in enumerate(base.FIELD_NAMES):
            base.control_put(s, field_index=field_index)
            address, length, kind, value = struct.unpack_from('<4Q', plan, 128 + 32 * field_index)
            payload = words(value)[:length] if kind == 0 else owner[enumeration.STAGE + value:enumeration.STAGE + value + length]
            classification, pages, observed, status, reason = base._transfer(s, pages, address, payload,
                field_index != 5, global_index, name, overrides)
            events.extend(observed)
            if classification == 'FATAL': return fatal(reason, status)
            if classification == 'FAULT': return replay(True)
        base.control_put(s, completed_bytes=completed + record['reclen'], completed_records=index + 1,
            record_index=index + 1, last_record_start=completed, field_index=6)
    return replay(False)

def system_fixture(owners, salt=71):
    result = bytearray(base.system_fixture(owners, salt=salt)); result[OUTER:OUTER + 128] = bytes(128)
    return bytes(result)

def setup(payload, *, owners=None):
    owners = base.owner_fixture(anonymous_pages=12) if owners is None else owners
    system, owner = system_fixture(owners), base.initial_directory_owner()
    image = enumeration.fd.coordinator.with_payload(payload)
    for entry, nr, descriptor, argument, count in ((enumeration.fd.INIT, 0, 0, 0, 0), (enumeration.fd.OPEN, 0, 2, 524288, 0)):
        owner = enumeration.fd.request(owner, nr, descriptor, argument, count)
        status, owner, stage = enumeration.fd.oracle(entry, image, owner, system[base.STAGE:base.STAGE + 4096],
            linear_return=len(payload), linear_payload=payload)
        if status != 0: raise AssertionError(('setup failed', entry, status))
        s = bytearray(system); s[base.STAGE:base.STAGE + 4096] = stage; system = bytes(s)
    return image, system, owner, base.physical_pages(owners)

def payload(names, *, tombstones=True):
    """Real ext2-format blocks with deleted records and filesystem-cookie gaps."""
    groups, group, used = [], [], 0
    for index, name in enumerate(names):
        width = max(12, (8 + len(name) + 3) // 4 * 4)
        if group and used + width > 1000: groups.append(group); group, used = [], 0
        group.append((11, bytes(name), 1)); used += width
    if group: groups.append(group)
    if not groups: groups = [[]]
    return b''.join(enumeration.fd.coordinator.model.one_block(1024, group + ([(0, b'', 0)] if tombstones else []))
                    for group in groups)

def drive(frame, image, directory_payload, system, owner, pages, *, overrides=(), visit=None):
    """Drive one public call; visit(entry,before,after,events) sees every stage.

    Each before/after tuple is (action,raw,system,owner,pages). Before.action is
    None. Entries are begin/copy/probe/replay and model-only provider setup is
    deliberately outside this function. No complete root is skipped.
    """
    raw = frame; trace, operations = [], []
    def record(entry, before, action, raw, system, owner, pages, events=()):
        after = (action, raw, system, owner, dict(pages))
        if visit: visit(entry, before, after, list(events))
        trace.append(dict(entry=entry, action=action, raw_result=get(raw, 112),
            committed_bytes=outer(system, 32), continued_batches=outer(system, 72)))
        operations.extend(events)
    before = (None, raw, system, owner, dict(pages))
    action, raw, system, owner = begin(raw, system, owner)
    record(BEGIN, before, action, raw, system, owner, pages)
    for step in range(100000):
        if action not in (1, 2): break
        before = (None, raw, system, owner, dict(pages))
        provider = enumeration.probe if action == 1 else enumeration.replay
        entry = enumeration.PROBE if action == 1 else enumeration.REPLAY
        code, owner, system = provider(image, owner, system,
            linear_return=len(directory_payload), linear_payload=directory_payload)
        record(entry, before, code, raw, system, owner, pages)
        if code not in (0, 1): raise AssertionError(('unexpected provider action', entry, code))
        before = (None, raw, system, owner, dict(pages))
        action, raw, system, owner, pages, events = copy(raw, system, owner, pages, overrides=overrides)
        record(COPY, before, action, raw, system, owner, pages, events)
    else: raise AssertionError('whole-call progress bound exhausted')
    return dict(action=action, raw=raw, system=system, owner=owner, pages=pages,
        operations=operations, trace=trace, native_calls=0, guest_boots=0)

def scenario(spec, *, owners=None, visit=None):
    image, system, owner, pages = setup(spec['payload'], owners=owners)
    initial_pages = dict(pages); transactions, operations, trace = [], [], []
    for frame in spec['frames']:
        result = drive(frame, image, spec['payload'], system, owner, pages,
            overrides=spec.get('overrides', ()), visit=visit)
        raw, system, owner, pages = (result[k] for k in ('raw','system','owner','pages'))
        transactions.append(dict(action=result['action'], raw_result=get(raw,112),
            cursor=get(owner, enumeration.fd.STATE+384+16), committed_bytes=outer(system,32),
            committed_records=outer(system,40), continued_batches=outer(system,72)))
        operations.extend(result['operations']); trace.extend(result['trace'])
        if result['action'] == 3: break
    return dict(name=spec.get('name','scenario'),raw=raw,system=system,owner=owner,pages=pages,
        initial_pages=initial_pages,transactions=transactions,operations=operations,trace=trace,
        native_calls=0,guest_boots=0)
