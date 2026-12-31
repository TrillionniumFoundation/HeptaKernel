#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author exclusive, pre-publication six-frame reservation and rollback."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PARENT = ROOT / 'src/disk_init_user_memory_claim.hepta'
SOURCE = ROOT / 'src/disk_init_exec_frame_reserve_v1.hepta'
ABI = ROOT / 'compatibility/disk-init-exec-frame-reserve-v1-abi.json'
PARENT_SHA = '5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7'
PMM_SHA = 'd54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c'
PROVIDER = 'native_disk_init_pmm_pages'
MAGIC = int.from_bytes(b'HKXRS001', 'little')
WORK_BYTES = 20480
BEFORE, AFTER, CURRENT, PREVIOUS, STAGED = 12288, 16384, 320, 4416, 8512
HELPERS = ('um_request', 'um_call', 'um_snapshot', 'um_copy_prefix',
           'um_distinct', 'um_allocation_valid', 'um_other_bytes',
           'um_pool_valid', 'um_invoke', 'um_read', 'um_write',
           'um_work_read', 'um_empty', 'um_copy')
EXPORTS = ('native_disk_init_exec_frame_reserve_v1',
           'native_disk_init_exec_frame_abort_v1',
           'native_disk_init_exec_frame_handoff_v1')


def sha(raw): return hashlib.sha256(raw).hexdigest()


def function(raw, name):
    found = re.findall(rb'^fn ' + name.encode() + rb'\([\s\S]*?^end\n', raw, re.M)
    assert len(found) == 1, name
    return found[0]


class Function:
    def __init__(self, name, args, result, effects='read,write,trap'):
        self.lines = [f'fn {name}({args}) -> ({result}) effects({effects}) entry(start)',
                      f'block start({args})']
        self.counter = 0
    def emit(self, line): self.lines.append(line)
    def v(self, kind, expression):
        self.counter += 1
        name = f'xr_v{self.counter}'
        self.emit(f'  {name}:{kind} = {expression}')
        return name
    def c(self, value, kind='u64'):
        return self.v(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))
    def op(self, kind, operation, *args):
        return self.v(kind, operation + '(' + ','.join(args) + ')')
    def call(self, kind, name, *args):
        return self.v(kind, 'call(' + ','.join(args) + ') ' + json.dumps({'function': name}, separators=(',', ':')))
    def r(self, source, offset):
        return self.call('u64', 'xr_read', source, self.c(offset), self.c(8))
    def mr(self, source, offset):
        return self.call('u64', 'xr_work_read', source, self.c(offset))
    def w(self, target, offset, value):
        return self.call('u64', 'xr_write', target, self.c(offset), value)
    def eq(self, left, right): return self.op('bool', 'compare.eq', left, right)
    def all(self, values):
        result = self.c(True, 'bool')
        for value in values: result = self.op('bool', 'bool.and', result, value)
        return result
    def block(self, name, args=''): self.emit(f'block {name}({args})')
    def ret(self, value): self.emit(f'  ret({value})')
    def end(self): return '\n'.join(self.lines + ['end']) + '\n'


def view(f, root, offset, count, writable=False):
    at = f.c(offset, 'usize') if isinstance(offset, int) else offset
    size = f.c(count, 'usize') if isinstance(count, int) else count
    return f.op('mutbuf' if writable else 'readbuf',
                'borrow.mut_range' if writable else 'borrow.read_range', root, at, size)


def end(f, *views):
    for item in reversed(views): f.emit(f'  _ = loan.end({item})')


def move(f, source, at, target, destination, count):
    r = view(f, source, at, count)
    w = view(f, target, destination, count, True)
    f.call('u64', 'xr_copy', r, w)
    end(f, r, w)


def same(f, left, at, right, other, count):
    a = view(f, left, at, count)
    b = view(f, right, other, count)
    result = f.call('bool', 'xr_equal', a, b)
    end(f, a, b)
    return result


def fill(f, target, offset, count):
    at, n, z = f.c(offset, 'usize'), f.c(count, 'usize'), f.c(0, 'u8')
    f.emit(f'  _ = buffer.fill_range({target},{at},{n},{z})')


def errors(f, labels, *, include_forward=False):
    for label, errno in [('invalid', 22), ('busy', 16), ('internal', 5), ('nomem', 12)]:
        if label not in labels:
            continue
        f.block(label)
        f.ret(f.c((-errno) % (1 << 64)))
    if include_forward:
        f.block('forward', 'status:u64')
        f.ret('status')


def generate():
    parent = PARENT.read_bytes()
    assert sha(parent) == PARENT_SHA
    assert sha((ROOT / 'src/pmm_multi_arena.hepta').read_bytes()) == PMM_SHA
    parts = ['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n',
             'exports(' + ','.join(EXPORTS) + ')\n',
             'import ' + PROVIDER + '(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n']
    def add(f): parts.append(f.end())

    # Every exported call checks all descriptors before reading a payload.
    for export in EXPORTS:
        reserve = export == EXPORTS[0]
        abort = export == EXPORTS[1]
        mtype = 'mutbuf' if reserve or abort else 'readbuf'
        f = Function(export, f'pool:readbuf,metadata:{mtype},work:mutbuf', 'u64')
        shape = f.all([f.eq(f.op('usize', 'buffer.len', p), f.c(n, 'usize'))
                       for p, n in [('pool', 12288), ('metadata', 4096), ('work', WORK_BYTES)]])
        f.emit(f'  branch {shape} state(pool,metadata,work) invalid()')
        f.block('state', f'p:readbuf,m:{mtype},w:mutbuf')
        if reserve:
            h = view(f, 'w', 0, 256)
            ready = f.call('bool', 'xr_empty', h)
            end(f, h)
        else:
            ready = f.all([f.eq(f.mr('w', 0), f.c(MAGIC)),
                           f.eq(f.mr('w', 96), f.c(1))])
        f.emit(f'  branch {ready} pool_check(p,m,w) busy()')
        f.block('pool_check', f'pp:readbuf,pm:{mtype},pw:mutbuf')
        valid = f.call('bool', 'xr_pool_valid', 'pp')
        f.emit(f'  branch {valid} preflight(pp,pm,pw) invalid()')
        f.block('preflight', f'ap:readbuf,am:{mtype},aw:mutbuf')
        if reserve:
            move(f, 'am', 0, 'aw', BEFORE, 4096)
            f.emit('  jump stage(ap,am,aw)')
        else:
            current = same(f, 'am', 0, 'aw', AFTER, 4096)
            f.emit(f'  branch {current} stage(ap,am,aw) busy()')
        f.block('stage', f'sp:readbuf,sm:{mtype},sw:mutbuf')
        result = f.call('u64', 'xr_stage', 'sp', 'sw')
        success = f.eq(result, f.c(0))
        refusal = f'forward({result})' if reserve else 'internal()'
        f.emit(f'  branch {success} recheck(sp,sm,sw) {refusal}')
        f.block('recheck', f'rp:readbuf,rm:{mtype},rw:mutbuf')
        if reserve:
            unchanged = same(f, 'rm', 0, 'rw', BEFORE, 4096)
            f.emit(f'  branch {unchanged} publish(rp,rm,rw) busy()')
        else:
            packet = same(f, 'rw', 0, 'rw', STAGED, 256)
            reproduced = same(f, 'rw', CURRENT, 'rw', AFTER, 4096)
            current = same(f, 'rm', 0, 'rw', AFTER, 4096)
            valid = f.all([packet, reproduced, current])
            f.emit(f'  branch {valid} publish(rp,rm,rw) internal()')
        f.block('publish', f'bp:readbuf,bm:{mtype},bw:mutbuf')
        if reserve:
            move(f, 'bw', CURRENT, 'bw', AFTER, 4096)
            move(f, 'bw', STAGED + 8, 'bw', 8, 248)
            used = f.v('usize', 'int.cast(' + f.r('bp', 32) + ') {"mode":"wrap"}')
            move(f, 'bw', CURRENT, 'bm', 0, used)
            f.w('bw', 0, f.c(MAGIC))
        elif abort:
            # All potentially refusing operations precede revocation and free.
            used = f.v('usize', 'int.cast(' + f.r('bp', 32) + ') {"mode":"wrap"}')
            f.w('bw', 0, f.c(0))
            move(f, 'bw', BEFORE, 'bm', 0, used)
            fill(f, 'bw', 8, 248)
        else:
            # Data-frame ownership passes to the terminal; reserve cannot free it.
            f.w('bw', 96, f.c(2))
        f.ret(f.c(0))
        errors(f, ('invalid', 'busy') if reserve else ('invalid', 'busy', 'internal'),
               include_forward=reserve)
        add(f)

    f = Function('xr_stage', 'pool:readbuf,work:mutbuf', 'u64')
    move(f, 'work', BEFORE, 'work', CURRENT, 4096)
    fill(f, 'work', STAGED, 256)
    f.call('u64', 'xr_request', 'work', f.c(2), f.c(0))
    code = f.call('u32', 'xr_call', 'work')
    good = f.all([f.eq(code, f.c(0, 'u32')),
                  f.eq(f.mr('work', 288), f.c(0)),
                  f.eq(f.mr('work', 304), f.c((1 << 64) - 1)),
                  same(f, 'work', CURRENT, 'work', BEFORE, 4096)])
    f.emit(f'  branch {good} geometry(pool,work) internal()')
    f.block('geometry', 'gp:readbuf,gw:mutbuf')
    stage = view(f, 'gw', CURRENT, 4096)
    good = f.call('bool', 'xr_geometry', 'gp', stage)
    end(f, stage)
    free = f.mr('gw', 296)
    f.emit(f'  branch {good} capacity(gp,gw,{free}) internal()')
    f.block('capacity', 'cp:readbuf,cw:mutbuf,cf:u64')
    enough = f.op('bool', 'compare.ge', 'cf', f.c(6))
    used = f.r('cp', 32)
    zero = f.c(0)
    f.emit(f'  branch {enough} loop(cp,cw,{used},cf,{zero}) nomem()')
    f.block('loop', 'lp:readbuf,lw:mutbuf,lu:u64,lf:u64,li:u64')
    more = f.op('bool', 'compare.lt', 'li', f.c(6))
    f.emit(f'  branch {more} allocate(lp,lw,lu,lf,li) query(lp,lw,lf)')
    f.block('allocate', 'ap:readbuf,aw:mutbuf,au:u64,af:u64,ai:u64')
    f.call('u64', 'xr_snapshot', 'aw', 'au')
    f.call('u64', 'xr_request', 'aw', f.c(0), f.c(1))
    code = f.call('u32', 'xr_call', 'aw')
    good = f.eq(code, f.c(0, 'u32'))
    f.emit(f'  branch {good} transition(ap,aw,au,af,ai) allocator_error({code})')
    f.block('transition', 'tp:readbuf,tw:mutbuf,tu:u64,tf:u64,ti:u64')
    ro = f.op('readbuf', 'borrow.read', 'tw')
    exact = f.call('bool', 'xr_allocation_valid', 'tp', ro)
    physical = f.r(ro, 296)
    unique = f.call('bool', 'xr_distinct', ro, 'ti', physical)
    end(f, ro)
    good = f.all([exact, unique])
    f.emit(f'  branch {good} remember(tp,tw,tu,tf,ti,{physical}) internal()')
    f.block('remember', 'rp:readbuf,rw:mutbuf,ru:u64,rf:u64,ri:u64,rpa:u64')
    arena = f.mr('rw', 304)
    delta = f.op('u64', 'int.mul.wrap', 'ri', f.c(8))
    pat = f.op('u64', 'int.add.wrap', delta, f.c(STAGED + 128))
    aat = f.op('u64', 'int.add.wrap', delta, f.c(STAGED + 176))
    f.call('u64', 'xr_write', 'rw', pat, 'rpa')
    f.call('u64', 'xr_write', 'rw', aat, arena)
    next_ = f.op('u64', 'int.add.wrap', 'ri', f.c(1))
    f.emit(f'  jump loop(rp,rw,ru,rf,{next_})')
    f.block('query', 'qp:readbuf,qw:mutbuf,qf:u64')
    move(f, 'qw', CURRENT, 'qw', PREVIOUS, 4096)
    f.call('u64', 'xr_request', 'qw', f.c(2), f.c(0))
    code = f.call('u32', 'xr_call', 'qw')
    remaining = f.op('u64', 'int.sub.wrap', 'qf', f.c(6))
    good = f.all([f.eq(code, f.c(0, 'u32')),
                  f.eq(f.mr('qw', 288), f.c(0)),
                  f.eq(f.mr('qw', 296), remaining),
                  f.eq(f.mr('qw', 304), f.c((1 << 64) - 1)),
                  same(f, 'qw', CURRENT, 'qw', PREVIOUS, 4096)])
    f.emit(f'  branch {good} receipt(qp,qw,qf,{remaining}) internal()')
    f.block('receipt', 'ep:readbuf,ew:mutbuf,ef:u64,ea:u64')
    fixed = {0: MAGIC, 8: 1, 16: 6, 24: 4096, 64: 1, 72: 3,
             80: 12587008, 88: 67108864, 96: 1}
    for offset, value in fixed.items(): f.w('ew', STAGED + offset, f.c(value))
    for offset, value in [(32, f.r('ep', 32)), (40, f.r('ep', 40)), (48, 'ef'), (56, 'ea')]:
        f.w('ew', STAGED + offset, value)
    f.ret(f.c(0))
    f.block('allocator_error', 'code:u32')
    exhausted = f.eq('code', f.c(5, 'u32'))
    f.emit(f'  branch {exhausted} nomem() internal()')
    errors(f, ('internal', 'nomem'))
    add(f)

    # A count-validated live state must retain the exact original arena geometry.
    # Free counts and bitmap occupancy may differ from the initial pool snapshot.
    f = Function('xr_geometry', 'pool:readbuf,metadata:readbuf', 'bool', 'read,trap')
    n = f.r('pool', 40)
    width = f.op('u64', 'int.add.wrap', f.c(32), f.op('u64', 'int.mul.wrap', n, f.c(8)))
    size = f.v('usize', f'int.cast({width}) {{"mode":"wrap"}}')
    header = same(f, 'pool', 4416, 'metadata', 0, size)
    zero = f.c(0)
    f.emit(f'  branch {header} loop(pool,metadata,{n},{zero}) no()')
    f.block('loop', 'lp:readbuf,lm:readbuf,ln:u64,li:u64')
    more = f.op('bool', 'compare.lt', 'li', 'ln')
    f.emit(f'  branch {more} arena(lp,lm,ln,li) yes()')
    f.block('arena', 'ap:readbuf,am:readbuf,an:u64,ai:u64')
    table_at = f.op('u64', 'int.add.wrap', f.c(24), f.op('u64', 'int.mul.wrap', 'ai', f.c(8)))
    off = f.call('u64', 'xr_read', 'am', table_at, f.c(8))
    old = f.op('u64', 'int.add.wrap', off, f.c(4416))
    tests = []
    for start, count in [(0, 32), (40, 24)]:
        a = f.op('u64', 'int.add.wrap', old, f.c(start))
        b = f.op('u64', 'int.add.wrap', off, f.c(start))
        aa = f.v('usize', f'int.cast({a}) {{"mode":"wrap"}}')
        bb = f.v('usize', f'int.cast({b}) {{"mode":"wrap"}}')
        tests.append(same(f, 'ap', aa, 'am', bb, count))
    valid = f.all(tests)
    next_ = f.op('u64', 'int.add.wrap', 'ai', f.c(1))
    f.emit(f'  branch {valid} loop(ap,am,an,{next_}) no()')
    f.block('yes'); f.ret(f.c(True, 'bool'))
    f.block('no'); f.ret(f.c(False, 'bool'))
    add(f)

    f = Function('xr_equal', 'a:readbuf,b:readbuf', 'bool', 'read,trap')
    size = f.op('usize', 'buffer.len', 'a')
    valid = f.eq(size, f.op('usize', 'buffer.len', 'b'))
    zero = f.c(0, 'usize')
    f.emit(f'  branch {valid} loop(a,b,{size},{zero}) no()')
    f.block('loop', 'la:readbuf,lb:readbuf,ln:usize,li:usize')
    more = f.op('bool', 'compare.lt', 'li', 'ln')
    f.emit(f'  branch {more} byte(la,lb,ln,li) yes()')
    f.block('byte', 'ba:readbuf,bb:readbuf,bn:usize,bi:usize')
    a = f.op('u8', 'buffer.load', 'ba', 'bi')
    b = f.op('u8', 'buffer.load', 'bb', 'bi')
    equal = f.eq(a, b)
    next_ = f.op('usize', 'int.add.wrap', 'bi', f.c(1, 'usize'))
    f.emit(f'  branch {equal} loop(ba,bb,bn,{next_}) no()')
    f.block('yes'); f.ret(f.c(True, 'bool'))
    f.block('no'); f.ret(f.c(False, 'bool'))
    add(f)
    for name in HELPERS:
        parts.append(function(parent, name).replace(b'um_', b'xr_').decode())
    raw = ''.join(parts).encode()
    inverse = {name: sha(function(raw, name.replace('um_', 'xr_')).replace(b'xr_', b'um_'))
               for name in HELPERS}
    assert all(inverse[name] == sha(function(parent, name)) for name in HELPERS)
    assert b'x86.' not in raw and raw.count(b'\nimport ') == 1
    return raw, inverse


def contract(raw, inverse):
    return dict(schema='heptakernel.disk-init-exec-frame-reserve-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(raw),
        profile='hepta.hia.program.disjoint.v1', exports=list(EXPORTS),
        export_arguments=[['readbuf','mutbuf','mutbuf'],['readbuf','mutbuf','mutbuf'],
                          ['readbuf','readbuf','mutbuf']],
        exact_root_bytes=[12288,4096,WORK_BYTES], machine_argument_words=6,
        result='u64', effects=['read','write','trap'], ordinary_import=PROVIDER,
        original_allocator=dict(source='src/pmm_multi_arena.hepta', sha256=PMM_SHA),
        retained_helpers=dict(source='src/disk_init_user_memory_claim.hepta', sha256=PARENT_SHA,
                              count=len(HELPERS), inverse_function_sha256=inverse,
                              change='private um_ to xr_ renames only'),
        regions=dict(receipt=[0,256],request=[256,32],reply=[288,24],
                     current=[CURRENT,4096],previous=[PREVIOUS,4096],
                     staged_receipt=[STAGED,256],before=[BEFORE,4096],after=[AFTER,4096]),
        receipt=dict(magic=MAGIC, magic_ascii='HKXRS001', version=1,
                     stage_offset=96, physical_pages_offset=128, arena_indices_offset=176,
                     stages=dict(EMPTY=0,PRIVATE_READY=1,TERMINAL_OWNED=2),
                     reserved_zero_offsets=[104,112,120,224,232,240,248],
                     page_order=['stack','code','data0','data1','data2','data3'],purpose=3),
        caller_preconditions=[
            'The original admitted pool and current official metadata have actual caller-authenticated provenance.',
            'All three root descriptors are resident, stable, disjoint kernel allocations.',
            'One exclusive nonreentrant BSP ownership interval extends from reserve through abort or terminal completion; no PMM consumer, DMA or asynchronous mutator may intervene.',
            'The work root is an exclusive linear lease: copies are not authority and must never be consumed as additional leases.',
            'Only PRIVATE_READY is abortable; no live CPU/DMA mapping may reference its six new frames. Private materialization aliases must be retired before abort.',
            'Handoff transfers all six frames and the authoritative lease to the future terminal. Its success is ownership transfer only, not an exec or hardware commit.',
            'The future terminal must settle both pre-publication failure and post-publication ownership; this reserve layer has no authority to free TERMINAL_OWNED frames.',
            'The initial six-frame claim, anonymous/heap ownership and all other allocated bits remain retained; neither their release nor a runtime integration is established.',
            'Shadow-table pages require a separate resident owner, exclusion and borrowing contract; these six frames are data frames only.'],
        publication=dict(ready_last=True, count_calls_per_stage=2, allocation_calls_per_stage=6,
                         full_before_after_bytes=4096, each_allocation_exact_transition=True,
                         reserve_partial_failures_publish_no_official_allocation=True,
                         rollback_requires_complete_live_after_equality=True,
                         rollback_replays_original_allocator_before_any_official_write=True,
                         abort_revokes_ready_before_official_restore=True,
                         handoff_only_authoritative_write='receipt.stage=TERMINAL_OWNED',
                         all_refusals_preserve_official_metadata=True,
                         all_abort_handoff_refusals_preserve_authoritative_receipt_before_after=True,
                         private_replay_scratch_may_change_on_late_refusal=True,
                         invalid_shape_zero_payload_reads_and_writes=True,
                         concurrent_or_fault_atomic=False),
        status=dict(success=0,invalid_shape_or_pool=-22,busy_or_stale=-16,
                    reserve_insufficient_pages=-12,unexpected_provider_or_lease_corruption=-5),
        live_page_table_publication=False, physical_frame_access=False,
        default_runtime_adopted=False, runtime_qualified=False,
        native_subject_executions=0, guest_executions=0,
        complete_graph_stack='UNQUALIFIED', full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    raw, inverse = generate()
    declared = (json.dumps(contract(raw, inverse), indent=2, sort_keys=True)+'\n').encode()
    if args.check:
        assert SOURCE.read_bytes() == raw
        assert ABI.read_bytes() == declared
    else:
        SOURCE.write_bytes(raw)
        ABI.write_bytes(declared)
    print(json.dumps(dict(status='PASS',source_bytes=len(raw),source_sha256=sha(raw),
                         inverse_helpers=len(inverse),native_subject_executions=0,guest_executions=0)))


if __name__ == '__main__': main()
