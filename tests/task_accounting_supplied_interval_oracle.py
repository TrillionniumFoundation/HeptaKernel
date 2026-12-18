#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary-byte interval model; no HIA or native execution."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError('Supplied-interval oracle requires Python without -O/-OO')

HERE = Path(__file__).resolve().parent
DEPENDENCIES = {
    'task_accounting_owned_group_oracle.py': 'c08f0ac4ae388b5ccdffb3d487d96532477c360c9ad9c5af9acea1ccd5875d8d',
    'task_accounting_leaf_oracle.py': '91ffcb4a4be29975f8e0ccbee37694567f9aee1ca740fbdd5cbb211dac9cc429',
    'task_group_accounting_oracle.py': '2ec58b74bcc6c245c1d407e46b9d2a80c757a15652fefa7c80468d282eb5a4bc',
}
for filename, expected in DEPENDENCIES.items():
    if hashlib.sha256((HERE / filename).read_bytes()).hexdigest() != expected:
        raise RuntimeError('Frozen provider model identity mismatch: ' + filename)
spec = importlib.util.spec_from_file_location('_interval_owned229', HERE / 'task_accounting_owned_group_oracle.py')
if spec is None or spec.loader is None:
    raise RuntimeError('Cannot load pinned coordinator model definitions')
COORDINATOR = importlib.util.module_from_spec(spec)
spec.loader.exec_module(COORDINATOR)

MAX = (1 << 64) - 1
PID_MAX = (1 << 31) - 1
INVALID, STALE, CLOSED, EXHAUSTED = MAX - 21, MAX - 10, MAX - 113, MAX - 74
OWNER_BYTES, WORK_BYTES, CONFIG_BYTES, REQUEST_BYTES = 480, 1416, 192, 160

def require(ok, message):
    if not ok:
        raise AssertionError(message)

def pack(values):
    values = tuple(values)
    require(all(type(x) is int and 0 <= x <= MAX for x in values), 'u64 data domain')
    return struct.pack('<' + 'Q' * len(values), *values)

def words(raw):
    require(type(raw) is bytes and len(raw) % 8 == 0, 'ordinary complete words')
    return struct.unpack('<' + 'Q' * (len(raw) // 8), raw)

def replace(raw, byte_offset, value):
    require(byte_offset % 8 == 0 and 0 <= byte_offset <= len(raw) - 8, 'model replacement range')
    return raw[:byte_offset] + pack((value,)) + raw[byte_offset + 8:]

def poison(seed, size=WORK_BYTES):
    return bytes((seed * 61 + index * 43 + 9) & 255 for index in range(size))

def _shapes(incoming, owner, work, size):
    require(type(incoming) is type(owner) is type(work) is bytes, 'pure byte-only model arguments')
    return len(incoming) == size and len(owner) == OWNER_BYTES and len(work) == WORK_BYTES

def _header_valid(h):
    return (len(h) == 12 and h[0] == 1 and h[1] != 0 and h[2] != 0
            and h[4] != h[5] and h[6] in (0, 1) and h[8] in (0, 1) and h[11] == 1)

def _response(status, owner, work, reason, *, reached=False, provider_status=None, control=None):
    return status, owner, work, dict(reason=reason, provider_model_called=reached,
        provider_model_status=provider_status, synthetic_return_override=control,
        synthetic_provider_control=control is not None, native_subject_calls=0)

def initialize(incoming, owner, work, *, provider_override=None):
    """New outer transition; existing coordinator model is only a provider."""
    if not _shapes(incoming, owner, work, CONFIG_BYTES):
        return _response(INVALID, owner, work, 'shape')
    h = words(incoming[:96])
    if not _header_valid(h) or h[10] != 0:
        return _response(INVALID, owner, work, 'outer-config-domain')
    if any(owner):
        return _response(CLOSED, owner, work, 'public-owner-not-zero')
    private = bytearray(work)
    private[:480] = incoming[:96] + bytes(384)
    status, group_after, nested_after, reason = COORDINATOR.initialize(
        incoming[96:], bytes(private[96:480]), bytes(private[640:1416]))
    private[96:480], private[640:1416] = group_after, nested_after
    actual_provider_status = status
    if provider_override is not None:
        require(type(provider_override) is int and 0 < provider_override <= MAX, 'nonzero u64 synthetic return')
        require(status == 0, 'controlled provider must first complete its normal model transition')
        status = provider_override
    if status != 0:
        return _response(status, owner, bytes(private), 'provider-init-' + reason,
                         reached=True, provider_status=actual_provider_status, control=provider_override)
    return _response(0, bytes(private[:480]), bytes(private), 'initialized', reached=True, provider_status=0)

def _request_domain(q):
    return (q[0] == 1 and q[1] != 0 and q[2] != 0 and q[8] in (0, 1)
            and 1 <= q[9] <= PID_MAX and q[10] != 0 and 1 <= q[11] <= PID_MAX
            and q[12] != 0 and q[5] <= q[13] and q[16] in (0, 1) and q[19] == 1)

def advance(incoming, owner, work, *, provider_override=None):
    if not _shapes(incoming, owner, work, REQUEST_BYTES):
        return _response(INVALID, owner, work, 'shape')
    q, h = words(incoming), words(owner[:96])
    if not _request_domain(q):
        return _response(INVALID, owner, work, 'request-domain')
    first, second = words(owner[160:320]), words(owner[320:480])
    sequence_sum = first[6] + second[6]
    if (not _header_valid(h) or first[1] != 1 or second[1] != 1
            or sequence_sum > MAX or h[10] != sequence_sum):
        return _response(INVALID, owner, work, 'outer-local-owner-only')
    wanted = (h[1], h[2], h[3], h[10], h[9], h[4 + h[6]], h[7], h[8])
    supplied = (q[1], q[2], q[3], q[4], q[5], q[6], q[7], q[8])
    if supplied != wanted:
        return _response(STALE, owner, work, 'outer-expected-tags')
    if q[14] not in (h[4], h[5]):
        return _response(INVALID, owner, work, 'next-slot-unmapped')
    next_member = 0 if q[14] == h[4] else 1
    if ((next_member == h[6] and q[15] != h[7])
            or (next_member != h[6] and q[15] <= h[7])):
        return _response(INVALID, owner, work, 'scheduler-owner-token-transition')
    if h[10] == MAX:
        return _response(EXHAUSTED, owner, work, 'interval-token-exhausted')
    elapsed = q[13] - h[9]
    utime, stime = (elapsed, 0) if h[8] == 0 else (0, elapsed)
    nested_request = pack((1, 0, q[9], q[10], q[17], h[6], q[11], q[12], q[18], 0,
                           utime, stime, elapsed, 0, 0, 0, 0, 0, 0, 0))
    private = bytearray(work)
    private[:480], private[480:640] = owner, nested_request
    status, group_after, nested_after, reason = COORDINATOR.apply(
        nested_request, bytes(private[96:480]), bytes(private[640:1416]))
    private[96:480], private[640:1416] = group_after, nested_after
    actual_provider_status = status
    if provider_override is not None:
        require(type(provider_override) is int and 0 < provider_override <= MAX, 'nonzero u64 synthetic return')
        require(status == 0, 'controlled provider must first complete its normal model transition')
        status = provider_override
    if status != 0:
        return _response(status, owner, bytes(private), 'provider-apply-' + reason,
                         reached=True, provider_status=actual_provider_status, control=provider_override)
    after_header = list(h)
    after_header[6:11] = (next_member, q[15], q[16], q[13], h[10] + 1)
    private[:96] = pack(after_header)
    return _response(0, bytes(private[:480]), bytes(private), 'interval-committed', reached=True, provider_status=0)

def config(*, member=0, classification=0, stamp=0, scheduler_token=17, mode=0, io=1,
           domain=9, epoch=3, cpu=4, leader_slot=100, worker_slot=200):
    return pack((1, domain, epoch, cpu, leader_slot, worker_slot, member, scheduler_token,
                 classification, stamp, 0, 1,
                 1, 42, 9001, 12, io, mode, 7001, 43, 7002, 0, 0, 0))

def expected_initial(cfg):
    """Direct independent config-to-record expression; no provider invocation."""
    c = words(cfg[96:])
    group = pack((1, c[1], c[2], c[3], c[4], c[5], 2, 0))
    leaves = b''.join(pack((1, 1, tid, incarnation, c[1], c[2], 0, c[3], c[4], c[5]) + (0,) * 10)
                      for tid, incarnation in ((c[1], c[6]), (c[7], c[8])))
    return cfg[:96] + group + leaves

def request(owner, *, delta=1, next_member=None, next_scheduler_token=None, next_class=None):
    h = words(owner[:96])
    selected = words(owner[160 + 160*h[6]:320 + 160*h[6]])
    member = h[6] if next_member is None else next_member
    token = h[7] + int(member != h[6]) if next_scheduler_token is None else next_scheduler_token
    classification = h[8] if next_class is None else next_class
    return pack((1, h[1], h[2], h[3], h[10], h[9], h[4+h[6]], h[7], h[8],
                 selected[4], selected[5], selected[2], selected[3], h[9]+delta,
                 h[4+member], token, classification, 1, selected[6], 1))

def seed(owner, *, sequence0=0, sequence1=0, cpu0=(0,0,0), cpu1=(0,0,0), member=None):
    """Synthetic ordinary predecessor data, never a trusted issuer or history proof."""
    require(sequence0 + sequence1 <= MAX, 'seed sequence sum domain')
    result = replace(owner, 80, sequence0 + sequence1)
    for slot, sequence, counters in ((0, sequence0, cpu0), (1, sequence1, cpu1)):
        base = 160 + 160*slot
        result = replace(result, base + 48, sequence)
        for index, value in enumerate(counters):
            result = replace(result, base + 80 + 8*index, value)
    if member is not None:
        result = replace(result, 48, member)
    return result

def expected_advance(incoming, before):
    """Independent final public-record formula; does not call any transition model."""
    q, h = words(incoming), words(before[:96])
    delta = q[13] - h[9]
    row_base = 160 + h[6]*160
    leaf = list(words(before[row_base:row_base+160]))
    leaf[6] += 1
    leaf[10] = (leaf[10] + (delta if h[8] == 0 else 0)) & MAX
    leaf[11] = (leaf[11] + (delta if h[8] == 1 else 0)) & MAX
    leaf[12] = (leaf[12] + delta) & MAX
    expected = before[:row_base] + pack(leaf) + before[row_base+160:]
    header = list(h)
    header[6:11] = (0 if q[14] == h[4] else 1, q[15], q[16], q[13], h[10]+1)
    return pack(header) + expected[96:]

def run_campaign():
    """Run only after separate source/scope review; preserve any partial result."""
    report = dict(schema='heptakernel.task-accounting-supplied-interval-oracle.v1',
        status='RUNNING', scope='Independent pure-byte outer interval model with pinned coordinator arithmetic definitions',
        native_subject_calls=0, HIA_compiled=False, HIA_interpreted=False, source_author_imported=False,
        old_model_selftests_called=0, Linux_reference_syscall_entries=0, full_linux_acceptance='HOLD',
        attempts=0, returns=0, raw_records=0, verified=0, records=[], histories={}, categories={},
        model_dependency_sha256=DEPENDENCIES, physical_address_reuse=False)
    rows = report['records']

    def record(name, operation, incoming, owner, work, expected, category, *,
               history=None, seeded=False, shape=False, override=None):
        before = (incoming, owner, work)
        report['attempts'] += 1
        function = initialize if operation == 'initialize' else advance
        result, after_owner, after_work, info = function(*before, provider_override=override)
        report['returns'] += 1
        row = dict(index=len(rows), name=name, operation=operation, category=category,
            history=history, synthetic_predecessor_seed=seeded, model_shape_only=shape,
            synthetic_provider_return_only=override is not None,
            expected_status=expected, actual_status=result, detail=info,
            input_hex=incoming.hex(), owner_before_hex=owner.hex(), owner_after_hex=after_owner.hex(),
            work_before_hex=work.hex(), work_after_hex=after_work.hex(), verified=False)
        rows.append(row)
        report['raw_records'] += 1
        require(before == (incoming, owner, work), name + ': immutable byte inputs')
        require(result == expected, name + ': exact full-u64 return')
        require(len(after_owner) == len(owner) and len(after_work) == len(work), name + ': complete output lengths')
        if result == 0:
            expected_owner = expected_initial(incoming) if operation == 'initialize' else expected_advance(incoming, owner)
            require(after_owner == expected_owner, name + ': independent complete public owner expression')
            require(after_work[:480] == after_owner, name + ': committed stage equals full public owner')
            h = words(after_owner[:96])
            require(h[10] == words(after_owner[160:320])[6] + words(after_owner[320:480])[6], name + ': nonoverflowing sequence/token relation')
        else:
            require(after_owner == owner, name + ': all480 public bytes preserved on ordinary nonzero')
        if not info['provider_model_called']:
            require(after_work == work, name + ': preflight refusal performs no private writes')
        if override is not None:
            require(info['provider_model_status'] == 0 and after_work != work, name + ': controlled nonzero after actual provider model success')
            if operation == 'advance':
                offset = 160 + words(owner[:96])[6]*160 + 48
                require(words(after_work[offset:offset+8])[0] == words(owner[offset:offset+8])[0]+1, name + ': private selected leaf consumed')
                require(after_owner[72:88] == owner[72:88], name + ': public stamp and interval token not committed')
        if history:
            indices = report['histories'].setdefault(history, [])
            if indices:
                previous = rows[indices[-1]]
                require(previous['owner_after_hex'] == row['owner_before_hex'] and previous['work_after_hex'] == row['work_before_hex'], name + ': same complete owner/work history without reset')
            indices.append(row['index'])
        row['verified'] = True
        report['verified'] += 1
        report['categories'][category] = report['categories'].get(category, 0)+1
        return after_owner, after_work

    try:
        cfg = config()
        base = expected_initial(cfg)
        q = request(base, delta=7)
        for mode in (0, 1):
            for member in (0, 1):
                for classification in (0, 1):
                    incoming = config(mode=mode, member=member, classification=classification)
                    record(f'init-{mode}-{member}-{classification}', 'initialize', incoming, bytes(480), poison(mode*4+member*2+classification), 0, 'constructor')
        for offset, value in ((0,0),(0,1<<32),(8,0),(16,0),(40,100),(48,2),(64,2),(80,1),(88,0),(88,(1<<32)+1)):
            record(f'init-domain-{offset}-{value}', 'initialize', replace(cfg,offset,value), bytes(480), poison(10), INVALID, 'outer-config-domain')
        for offset in (0,7,95,96,207,479):
            damaged=bytearray(480);damaged[offset]=1
            record(f'init-occupied-{offset}', 'initialize', cfg, bytes(damaged), poison(11), CLOSED, 'constructor-custody')
        for offset,value in ((96,0),(104,0),(120,9),(120,64),(128,2),(136,2),(152,42),(168,1)):
            record(f'init-inner-{offset}-{value}', 'initialize', replace(cfg,offset,value), bytes(480), poison(12), INVALID, 'provider-config-domain')
        occupied=bytes(479)+b'\x01'
        record('init-outer-domain-before-closed', 'initialize', replace(cfg,8,0), occupied, poison(13), INVALID, 'combined-precedence')
        record('init-closed-before-unreached-inner', 'initialize', replace(cfg,120,9), occupied, poison(14), CLOSED, 'combined-precedence')

        domain_changes=((0,0),(0,(1<<32)+1),(8,0),(16,0),(64,2),(64,1<<32),(72,0),(72,PID_MAX+1),(80,0),
                        (88,0),(88,PID_MAX+1),(96,0),(104,0),(128,2),(128,1<<32),(152,0),(152,(1<<32)+1))
        domain_base=expected_initial(config(stamp=1))
        for offset,value in domain_changes:
            rq=request(domain_base,delta=7)
            record(f'request-domain-{offset}-{value}', 'advance', replace(rq,offset,value), domain_base, poison(15), INVALID, 'request-domain')
        for offset in (8,16,24,32,40,48,56,64):
            value=words(q)[offset//8]+1
            if offset==64:value=1
            record(f'outer-stale-{offset}', 'advance', replace(q,offset,value), base, poison(16), STALE, 'outer-stale')
        for offset,value in ((72,44),(80,9002),(88,44),(96,7003),(136,0),(136,2),(136,(1<<32)+1),(144,1),(144,1<<32)):
            record(f'inner-stale-{offset}', 'advance', replace(q,offset,value), base, poison(17), STALE, 'provider-stale')
        for offset,value in ((0,0),(8,0),(16,0),(40,100),(48,2),(64,2),(88,0),(168,0),(168,2),(328,2),(208,1)):
            record(f'owner-local-{offset}', 'advance', q, replace(base,offset,value), poison(18), INVALID, 'outer-owner-local')
        overflow=replace(replace(replace(base,208,MAX),368,1),80,0)
        record('owner-sequence-sum-overflow', 'advance', q, overflow, poison(19), INVALID, 'outer-owner-local', seeded=True)
        for offset,value in ((96,0),(144,1),(152,1),(160,0),(176,0),(184,0),(200,0),(216,9),(224,2),(232,2),(336,42)):
            record(f'owner-inner-{offset}', 'advance', q, replace(base,offset,value), poison(20), INVALID, 'provider-owner-canonical')
        record('unmapped-next-slot', 'advance', replace(q,112,300), base, poison(21), INVALID, 'scheduler-transition')
        for next_token in (0,16,18,MAX):
            record(f'same-slot-wrong-token-{next_token}', 'advance', request(base,delta=1,next_scheduler_token=next_token), base, poison(22), INVALID, 'scheduler-transition')
        for next_token in (0,16,17):
            record(f'switch-not-newer-{next_token}', 'advance', request(base,delta=1,next_member=1,next_scheduler_token=next_token), base, poison(23), INVALID, 'scheduler-transition')
        record('full-high-scheduler-switch', 'advance', request(base,delta=1,next_member=1,next_scheduler_token=1<<63), base, poison(24), 0, 'u64-boundary')
        for offset in (8,16,24,48,56):
            record(f'outer-high-bit-stale-{offset}', 'advance', replace(q,offset,words(q)[offset//8]+(1<<32)), base, poison(25), STALE, 'full-u64-tags')

        bad=replace(base,152,1)
        record('outer-invalid-before-unreached-inner', 'advance', replace(q,8,0), bad, poison(26), INVALID, 'combined-precedence')
        record('outer-stale-before-unreached-inner', 'advance', replace(q,8,10), bad, poison(27), STALE, 'combined-precedence')
        record('transition-invalid-before-unreached-inner', 'advance', replace(q,112,300), bad, poison(28), INVALID, 'combined-precedence')
        record('outer-stale-before-transition-invalid', 'advance', replace(replace(q,8,10),112,300), base, poison(29), STALE, 'combined-precedence')
        record('reached-inner-invalid-before-inner-stale', 'advance', replace(q,72,44), bad, poison(30), INVALID, 'combined-precedence')
        capacity_bad=seed(bad,sequence0=MAX-1,sequence1=1)
        record('tokenMAX-before-unreached-inner-error', 'advance', request(capacity_bad,delta=0), capacity_bad, poison(31), EXHAUSTED, 'combined-precedence', seeded=True)
        final_live=seed(base,sequence0=MAX,sequence1=0)
        record('tokenMAX-before-unreached-liveMAX-invalid', 'advance', request(final_live,delta=0), final_live, poison(32), EXHAUSTED, 'combined-precedence', seeded=True)
        reserved=seed(base,sequence0=MAX-1)
        record('selected-leaf-final-sequence-reserved', 'advance', request(reserved,delta=0), reserved, poison(33), EXHAUSTED, 'provider-sequence-reserve', seeded=True)

        for stamp in (0,999,1<<32,(1<<63)-1,1<<63,MAX-1,MAX):
            owner=expected_initial(config(stamp=stamp))
            for delta in (0,1) if stamp<MAX else (0,):
                record(f'stamp-{stamp}-{delta}', 'advance', request(owner,delta=delta), owner, poison(34), 0, 'stamp-boundary')
        for delta in (1<<32,1<<63,MAX):
            record(f'full-u64-elapsed-{delta}', 'advance', request(base,delta=delta), base, poison(48), 0, 'full-u64-elapsed')
        wide_identity_cfg=cfg
        for offset,value in ((104,PID_MAX),(112,MAX),(144,MAX),(152,1),(160,1<<63)):
            wide_identity_cfg=replace(wide_identity_cfg,offset,value)
        wide_identity_owner=expected_initial(wide_identity_cfg)
        record('PIDMAX-wide-incarnations-init', 'initialize', wide_identity_cfg, bytes(480), poison(49), 0, 'identity-boundary')
        record('PIDMAX-wide-incarnations-advance', 'advance', request(wide_identity_owner,delta=1), wide_identity_owner, poison(50), 0, 'identity-boundary', seeded=True)
        crossing=seed(base,sequence0=(1<<32)-1)
        record('interval-and-leaf-sequence-cross32', 'advance', request(crossing,delta=0), crossing, poison(51), 0, 'full-u64-sequences', seeded=True)
        high=expected_initial(config(domain=MAX,epoch=1<<63,cpu=MAX,leader_slot=1<<32,worker_slot=MAX,scheduler_token=MAX))
        record('all-high-tags-same-slot-tokenMAX', 'advance', request(high,delta=0,next_class=1), high, poison(35), 0, 'u64-boundary')
        for token in (0,MAX):
            record(f'owner-tokenMAX-cannot-switch-{token}', 'advance', request(high,delta=0,next_member=1,next_scheduler_token=token), high, poison(36), INVALID, 'u64-boundary')
        for member in (0,1):
            for classification in (0,1):
                owner=expected_initial(config(member=member,classification=classification))
                owner=seed(owner,sequence0=1,sequence1=1,cpu0=(MAX,MAX,MAX),cpu1=(MAX,MAX,MAX))
                record(f'CPU-wrap-{member}-{classification}', 'advance', request(owner,delta=1), owner, poison(37), 0, 'u64-CPU-wrap', seeded=True)
        io_owner=seed(base,sequence0=1)
        for offset,value in ((264,17),(272,19),(280,23),(288,511),(296,1025),(304,29),(312,31)):
            io_owner=replace(io_owner,offset,value)
        record('nonCPU-amounts-remain-unchanged', 'advance', request(io_owner,delta=11), io_owner, poison(38), 0, 'nonCPU-preservation', seeded=True)
        disabled=expected_initial(config(mode=1,io=0))
        record('mode1-disabledIO-ordinary-interval', 'advance', request(disabled,delta=999,next_member=1,next_class=1), disabled, poison(39), 0, 'units')

        owner,work=record('history-init','initialize',cfg,bytes(480),poison(40),0,'history',history='old-class-and-slot')
        for index,(delta,member,classification) in enumerate(((1,0,1),(999,1,0),(7,1,1),(0,0,1),(11,0,0),(13,1,0))):
            owner,work=record(f'history-charge-{index}','advance',request(owner,delta=delta,next_member=member,next_class=classification),owner,work,0,'history',history='old-class-and-slot')
        owner,work=record('maxstamp-init','initialize',config(stamp=MAX,scheduler_token=MAX),bytes(480),poison(41),0,'history',history='maxstamp-zero-replay')
        same_request=request(owner,delta=0)
        owner,work=record('maxstamp-zero','advance',same_request,owner,work,0,'history',history='maxstamp-zero-replay')
        owner,work=record('maxstamp-exact-replay','advance',same_request,owner,work,STALE,'history',history='maxstamp-zero-replay')
        owner,work=record('maxstamp-new-zero','advance',request(owner,delta=0),owner,work,0,'history',history='maxstamp-zero-replay')
        owner,work=record('recovery-init','initialize',cfg,bytes(480),poison(42),0,'history',history='inner-refusal-recovery')
        original_request=request(owner,delta=5)
        owner,work=record('inner-stale-private','advance',replace(original_request,144,1),owner,work,STALE,'history',history='inner-refusal-recovery')
        owner,work=record('same-owner-work-retry','advance',original_request,owner,work,0,'history',history='inner-refusal-recovery')
        owner,work=record('committed-stale','advance',original_request,owner,work,STALE,'history',history='inner-refusal-recovery')
        owner,work=record('fresh-followup','advance',request(owner,delta=3),owner,work,0,'history',history='inner-refusal-recovery')
        owner=seed(base,sequence0=MAX-2,sequence1=1,member=1);work=poison(43)
        last_request=request(owner,delta=0)
        owner,work=record('last-global-token','advance',last_request,owner,work,0,'history',history='global-token-exhaustion',seeded=True)
        owner,work=record('last-request-stale-first','advance',last_request,owner,work,STALE,'history',history='global-token-exhaustion')
        owner,work=record('fresh-but-exhausted','advance',request(owner,delta=0),owner,work,EXHAUSTED,'history',history='global-token-exhaustion')

        for control in (71,1<<32,1<<63,MAX):
            record(f'controlled-init-return-{control}','initialize',cfg,bytes(480),poison(44),control,'synthetic-provider-return',override=control)
            owner,work=base,poison(45)
            original_request=request(owner,delta=7)
            history=f'controlled-return-{control}'
            owner,work=record(f'controlled-private-consume-{control}','advance',original_request,owner,work,control,'synthetic-provider-return',history=history,seeded=True,override=control)
            owner,work=record(f'controlled-same-work-retry-{control}','advance',original_request,owner,work,0,'history',history=history)
            owner,work=record(f'controlled-after-commit-stale-{control}','advance',original_request,owner,work,STALE,'history',history=history)
        owner,work=record('eoi-history-init','initialize',cfg,bytes(480),poison(46),0,'history',history='external-EOI71-after-commit')
        original_request=request(owner,delta=9,next_member=1)
        owner,work=record('interval-committed-before-external-EOI','advance',original_request,owner,work,0,'history',history='external-EOI71-after-commit')
        rows[-1]['synthetic_external_terminal_observation']=dict(EOI_status=71,real_EOI_executed=False,interval_already_committed=True,rollback_performed=False)
        record('EOI71-does-not-authorize-replay','advance',original_request,owner,work,STALE,'history',history='external-EOI71-after-commit')

        for operation,incoming,size in (('initialize',cfg,192),('advance',q,160)):
            owner=bytes(480) if operation=='initialize' else base
            for arg_index in (0,1,2):
                for delta in (-1,1):
                    args=[incoming,owner,poison(47)]
                    raw=args[arg_index]
                    args[arg_index]=raw[:len(raw)-1] if delta<0 else raw+b'\x00'
                    record(f'model-shape-{operation}-{arg_index}-{delta}',operation,*args,INVALID,'model-shape-only',shape=True)
        report['status']='PURE_DATA_MODEL_PASS'
    except Exception as exc:
        report['status']='PURE_DATA_MODEL_FAIL'
        report['error']=repr(exc)
    report['cases']=len(rows)
    report['verified_success']=sum(row['verified'] and row['actual_status']==0 for row in rows)
    report['verified_refusals']=sum(row['verified'] and row['actual_status']!=0 for row in rows)
    report['coordinator_model_calls']=sum(row['detail']['provider_model_called'] for row in rows)
    report['synthetic_provider_control_records']=sum(row['synthetic_provider_return_only'] for row in rows)
    report['model_shape_only_records']=sum(row['model_shape_only'] for row in rows)
    report['synthetic_predecessor_seed_records']=sum(row['synthetic_predecessor_seed'] for row in rows)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selftest',action='store_true',required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():
        raise RuntimeError('Refusing to overwrite original model evidence')
    report=run_campaign()
    raw=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('xb') as stream:stream.write(raw)
    require(args.output.read_bytes()==raw,'complete model report exact readback')
    print(json.dumps(dict(status=report['status'],cases=report['cases'],attempts=report['attempts'],returns=report['returns'],verified=report['verified'],
        success=report['verified_success'],refusals=report['verified_refusals'],histories=len(report['histories']),model_shape_only_records=report['model_shape_only_records'],
        synthetic_provider_control_records=report['synthetic_provider_control_records'],output=str(args.output),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        compiler_invocations=0,native_subject_calls=0,HIA_interpreted=False),sort_keys=True))
    if report['status']!='PURE_DATA_MODEL_PASS':raise SystemExit(1)

if __name__=='__main__':main()
