#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author private HIA vectored I/O coordination inside the owned frame object.

No machine code is emitted here. The retained native compiler and unchanged
ownership, transfer, and scalar file providers implement every runtime step.
"""
from __future__ import annotations
import author_disk_init_owned_piov2 as piov2

VM_CONTEXT_BYTES = 81920
CONTEXT_BYTES = piov2.CONTEXT_BYTES
TABLE_AT, TABLE_BYTES = 81920, 16384
PAYLOAD_AT, PAYLOAD_BYTES = 98304, 4096
SCALAR_AT, SCALAR_BYTES = 102400, 136
COPY_REQUEST_AT, COPY_REQUEST_BYTES = 102536, 64
COPY_PLAN_AT, COPY_PLAN_BYTES = 102600, 192
CONTROL_AT, CONTROL_BYTES = 102792, 32
REGIONS = {
    'iovec_table': dict(offset=TABLE_AT, bytes=TABLE_BYTES),
    'iovec_payload': dict(offset=PAYLOAD_AT, bytes=PAYLOAD_BYTES),
    'iovec_scalar_request': dict(offset=SCALAR_AT, bytes=SCALAR_BYTES),
    'iovec_copy_request': dict(offset=COPY_REQUEST_AT, bytes=COPY_REQUEST_BYTES),
    'iovec_copy_plan': dict(offset=COPY_PLAN_AT, bytes=COPY_PLAN_BYTES),
    'iovec_control': dict(offset=CONTROL_AT, bytes=CONTROL_BYTES),
    **piov2.REGIONS,
}
FUNCTIONS = {
    'uc_iovec_run', 'uc_iovec_admit', 'uc_iovec_import', 'uc_iovec_range',
    'uc_iovec_copy', 'uc_iovec_memcpy', 'uc_iovec_data', 'uc_iovec_commit',
} | piov2.FUNCTIONS
U64 = (1 << 64) - 1
SIGNED_MAX = (1 << 63) - 1
USER_MAX = (1 << 47) - 4096
RW_MAX = 0x7ffff000


def body(Text, frame):
    t = Text()
    stage_at, request_at, state_at, owner_bytes = (frame[key] for key in
        ('stage', 'request', 'state', 'owners'))
    legacy_start, legacy_end, request_magic = (frame[key] for key in
        ('legacy_start', 'legacy_end', 'request_magic'))

    def cast(value, kind='usize'):
        return t.value(kind, 'int.cast(' + value + ') {"mode":"wrap"}')

    def minimum(a, b, kind='u64'):
        return t.op(kind, 'select', t.op('bool', 'compare.lt', a, b), a, b)

    def read_at(root, offset):
        return t.call('u64', 'uc_frame_read_frame', root, offset)

    def move(root, source, destination, count):
        return t.call('u32', 'uc_iovec_memcpy', root, source, destination, count)

    def is_reading(root):
        number = t.read(root, SCALAR_AT)
        return t.op('bool', 'bool.or', t.op('bool', 'compare.eq', number, t.c(0, 'u64')),
                    t.op('bool', 'compare.eq', number, t.c(17, 'u64')))

    def is_positional(root):
        number = t.read(root, SCALAR_AT)
        return t.op('bool', 'bool.or', t.op('bool', 'compare.eq', number, t.c(17, 'u64')),
                    t.op('bool', 'compare.eq', number, t.c(18, 'u64')))

    def is_v2(root):
        number = t.op('u64', 'bit.and', t.read(root, request_at), t.c(0xffffffff, 'u64'))
        return t.op('bool', 'bool.or', t.op('bool', 'compare.eq', number, t.c(327, 'u64')),
                    t.op('bool', 'compare.eq', number, t.c(328, 'u64')))

    def copy_request(root, address, count, direction):
        fields = [t.c(request_magic, 'u64'), t.c(1, 'u64'), direction,
                  address, count, t.c(0, 'u64'), t.c(0, 'u64'), t.c(0, 'u64')]
        for index, value in enumerate(fields):
            t.write(root, COPY_REQUEST_AT + index * 8, value)

    def errors(*selected):
        for label, code in (('fault', 14), ('invalid', 22), ('internal', 5)):
            if label not in selected: continue
            t.line('block ' + label + '()')
            t.line('  ret(' + t.c((-code) & U64, 'u64') + ')')

    t.line('fn uc_iovec_run(user:mutbuf,context:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(user:mutbuf,context:mutbuf)')
    for offset in range(0, 128, 8):
        t.write('context', SCALAR_AT + offset, t.read('context', request_at + offset))
    number = t.op('u64', 'bit.and', t.read('context', request_at), t.c(0xffffffff, 'u64'))
    writing = t.op('bool', 'bool.or', t.op('bool', 'compare.eq', number, t.c(20, 'u64')),
                   t.op('bool', 'bool.or', t.op('bool', 'compare.eq', number, t.c(296, 'u64')),
                        t.op('bool', 'compare.eq', number, t.c(328, 'u64'))))
    positioned = t.op('bool', 'bool.or', t.op('bool', 'compare.eq', number, t.c(295, 'u64')),
                      t.op('bool', 'compare.eq', number, t.c(296, 'u64')))
    explicit_v2 = t.op('bool', 'bool.and', is_v2('context'),
                       t.op('bool', 'compare.ne', t.read('context', request_at + 64), t.c(U64, 'u64')))
    positioned = t.op('bool', 'bool.or', positioned, explicit_v2)
    sequential_number = t.op('u64', 'select', writing, t.c(1, 'u64'), t.c(0, 'u64'))
    positioned_number = t.op('u64', 'select', writing, t.c(18, 'u64'), t.c(17, 'u64'))
    t.write('context', SCALAR_AT, t.op('u64', 'select', positioned, positioned_number, sequential_number))
    t.write('context', SCALAR_AT + 32, t.c(legacy_start, 'u64'))
    for offset in (40, 128): t.write('context', SCALAR_AT + offset, t.c(0, 'u64'))
    admitted = t.call('u64', 'uc_iovec_admit', 'context')
    good = t.op('bool', 'compare.eq', admitted, t.c(0, 'u64'))
    t.line('  branch ' + good + ' import(user,context) returned(' + admitted + ')')
    t.line('block import(user:mutbuf,context:mutbuf)')
    total = t.call('u64', 'uc_iovec_import', 'user', 'context')
    valid = t.op('bool', 'compare.le', total, t.c(RW_MAX, 'u64'))
    t.line('  branch ' + valid + ' empty(user,context,' + total + ') returned(' + total + ')')
    t.line('block empty(user:mutbuf,context:mutbuf,total:u64)')
    positive = t.op('bool', 'compare.ne', 'total', t.c(0, 'u64'))
    t.line('  branch ' + positive + ' position(user,context,total) returned(total)')
    t.line('block position(user:mutbuf,context:mutbuf,total:u64)')
    fd = t.op('u64', 'bit.and', t.read('context', request_at + 24), t.c(0xffffffff, 'u64'))
    fd_at = t.op('usize', 'int.add.wrap', t.c(state_at + 8), cast(t.op('u64', 'int.mul.wrap', fd, t.c(32, 'u64'))))
    obj = read_at('context', fd_at)
    ofd_at = t.op('usize', 'int.add.wrap', t.c(state_at + 384 + 16), cast(t.op('u64', 'int.mul.wrap',
        t.op('u64', 'int.sub.wrap', obj, t.c(1, 'u64')), t.c(48, 'u64'))))
    cursor = read_at('context', ofd_at)
    position = t.op('u64', 'select', is_positional('context'), t.read('context', SCALAR_AT + 64), cursor)
    room = t.op('u64', 'int.sub.wrap', t.c(SIGNED_MAX, 'u64'), position)
    valid = t.op('bool', 'bool.and', t.op('bool', 'compare.le', position, t.c(SIGNED_MAX, 'u64')),
                 t.op('bool', 'compare.le', 'total', room))
    t.line('  branch ' + valid + ' bound(user,context,total) invalid()')
    t.line('block bound(user:mutbuf,context:mutbuf,total:u64)')
    bounded = minimum('total', t.c(4096, 'u64'))
    t.write('context', SCALAR_AT + 40, bounded)
    t.write('context', CONTROL_AT + 8, 'total')
    amount = t.call('u64', 'uc_iovec_admit', 'context')
    valid = t.op('bool', 'compare.le', amount, bounded)
    t.line('  branch ' + valid + ' admitted(user,context,' + amount + ') returned(' + amount + ')')
    t.line('block admitted(user:mutbuf,context:mutbuf,amount:u64)')
    nonempty = t.op('bool', 'compare.ne', 'amount', t.c(0, 'u64'))
    t.line('  branch ' + nonempty + ' payload(user,context,amount) returned(amount)')
    t.line('block payload(user:mutbuf,context:mutbuf,amount:u64)')
    t.write('context', CONTROL_AT + 16, 'amount')
    t.line('  branch ' + is_reading('context') + ' retain_read(user,context,amount) transfer(user,context)')
    t.line('block retain_read(user:mutbuf,context:mutbuf,amount:u64)')
    move('context', t.c(stage_at), t.c(PAYLOAD_AT), cast('amount'))
    t.line('  jump transfer(user,context)')
    t.line('block transfer(user:mutbuf,context:mutbuf)')
    copied = t.call('u64', 'uc_iovec_data', 'user', 'context')
    valid = t.op('bool', 'compare.le', copied, t.read('context', CONTROL_AT + 16))
    t.line('  branch ' + valid + ' commit(context,' + copied + ') returned(' + copied + ')')
    t.line('block commit(context:mutbuf,copied:u64)')
    t.write('context', SCALAR_AT + 128, 'copied')
    move('context', t.c(PAYLOAD_AT), t.c(stage_at), cast('copied'))
    result = t.call('u64', 'uc_iovec_commit', 'context')
    t.line('  ret(' + result + ')')
    t.line('block returned(value:u64)'); t.line('  ret(value)')
    errors('invalid'); t.line('end')

    t.line('fn uc_iovec_admit(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(context:mutbuf)')
    rwf = t.op('bool', 'bool.and', is_v2('context'),
               t.op('bool', 'compare.ne', t.read('context', SCALAR_AT + 40), t.c(0, 'u64')))
    t.line('  branch ' + rwf + ' rwf(context) scalar(context)')
    t.line('block rwf(context:mutbuf)')
    t.line('  ret(' + t.call('u64', 'uc_rwf_admit', 'context') + ')')
    t.line('block scalar(context:mutbuf)')
    t.line('  branch ' + is_positional('context') + ' positioned(context) sequential(context)')
    t.line('block positioned(context:mutbuf)')
    t.line('  branch ' + is_reading('context') + ' pread(context) pwrite(context)')
    t.line('block sequential(context:mutbuf)')
    t.line('  branch ' + is_reading('context') + ' read(context) write(context)')
    for label, provider in (('read', 'vfs_read_stage'), ('write', 'vfs_write_preflight'),
                            ('pread', 'vfs_pread_stage'), ('pwrite', 'vfs_pio_preflight')):
        t.line('block ' + label + '(context:mutbuf)')
        request = t.borrow('readbuf', 'context', SCALAR_AT, SCALAR_BYTES)
        if label in ('read', 'pread'): stage = t.borrow('mutbuf', 'context', stage_at, 4096)
        state = t.borrow('mutbuf', 'context', state_at, 9024)
        args = (request, stage, state) if label in ('read', 'pread') else (request, state)
        result = t.call('u64', provider, *args); t.end(*args)
        t.line('  ret(' + result + ')')
    t.line('end')

    t.line('fn uc_iovec_import(user:mutbuf,context:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(user:mutbuf,context:mutbuf)')
    count = t.op('u64', 'bit.and', t.read('context', request_at + 40), t.c(0xffffffff, 'u64'))
    valid = t.op('bool', 'compare.le', count, t.c(1024, 'u64'))
    t.line('  branch ' + valid + ' count(user,context,' + count + ') invalid()')
    t.line('block count(user:mutbuf,context:mutbuf,count:u64)')
    t.write('context', CONTROL_AT, 'count')
    positive = t.op('bool', 'compare.ne', 'count', t.c(0, 'u64'))
    t.line('  branch ' + positive + ' address(user,context,count) done(count)')
    t.line('block address(user:mutbuf,context:mutbuf,count:u64)')
    length = t.op('u64', 'int.mul.wrap', 'count', t.c(16, 'u64'))
    valid = t.call('bool', 'uc_iovec_range', t.read('context', request_at + 32), length)
    t.line('  branch ' + valid + ' chunks(user,context,' + t.c(0) + ',' + cast(length) + ') fault()')
    t.line('block chunks(user:mutbuf,context:mutbuf,offset:usize,length:usize)')
    more = t.op('bool', 'compare.lt', 'offset', 'length')
    t.line('  branch ' + more + ' chunk(user,context,offset,length) ranges(context,' + t.c(0) + ',' + t.c(0, 'u64') + ')')
    t.line('block chunk(user:mutbuf,context:mutbuf,offset:usize,length:usize)')
    needed = minimum(t.op('usize', 'int.sub.wrap', 'length', 'offset'), t.c(4096), 'usize')
    address = t.op('u64', 'int.add.wrap', t.read('context', request_at + 32), cast('offset', 'u64'))
    copy_request('context', address, cast(needed, 'u64'), t.c(0, 'u64'))
    copied = t.call('u64', 'uc_iovec_copy', 'user', 'context')
    valid = t.op('bool', 'compare.le', copied, cast(needed, 'u64'))
    t.line('  branch ' + valid + ' retain(user,context,offset,length,' + needed + ',' + cast(copied) + ') done(' + copied + ')')
    t.line('block retain(user:mutbuf,context:mutbuf,offset:usize,length:usize,needed:usize,copied:usize)')
    move('context', t.c(stage_at), t.op('usize', 'int.add.wrap', t.c(TABLE_AT), 'offset'), 'copied')
    t.line('  jump lengths(user,context,offset,length,needed,copied,' + t.c(0) + ')')
    t.line('block lengths(user:mutbuf,context:mutbuf,offset:usize,length:usize,needed:usize,copied:usize,index:usize)')
    complete = t.op('bool', 'compare.le', t.op('usize', 'int.add.wrap', 'index', t.c(16)), 'copied')
    t.line('  branch ' + complete + ' signed_length(user,context,offset,length,needed,copied,index) chunk_end(user,context,offset,length,needed,copied)')
    t.line('block signed_length(user:mutbuf,context:mutbuf,offset:usize,length:usize,needed:usize,copied:usize,index:usize)')
    at = t.op('usize', 'int.add.wrap', t.c(TABLE_AT + 8), t.op('usize', 'int.add.wrap', 'offset', 'index'))
    valid = t.op('bool', 'compare.le', read_at('context', at), t.c(SIGNED_MAX, 'u64'))
    following = t.op('usize', 'int.add.wrap', 'index', t.c(16))
    t.line('  branch ' + valid + ' lengths(user,context,offset,length,needed,copied,' + following + ') invalid()')
    t.line('block chunk_end(user:mutbuf,context:mutbuf,offset:usize,length:usize,needed:usize,copied:usize)')
    complete = t.op('bool', 'compare.eq', 'needed', 'copied')
    following = t.op('usize', 'int.add.wrap', 'offset', 'needed')
    t.line('  branch ' + complete + ' chunks(user,context,' + following + ',length) fault()')
    t.line('block ranges(context:mutbuf,index:usize,total:u64)')
    count = t.read('context', CONTROL_AT)
    more = t.op('bool', 'compare.lt', cast('index', 'u64'), count)
    t.line('  branch ' + more + ' range(context,index,total,' + count + ') done(total)')
    t.line('block range(context:mutbuf,index:usize,total:u64,count:u64)')
    at = t.op('usize', 'int.add.wrap', t.c(TABLE_AT), t.op('usize', 'int.mul.wrap', 'index', t.c(16)))
    base = read_at('context', at)
    length = read_at('context', t.op('usize', 'int.add.wrap', at, t.c(8)))
    single = t.op('bool', 'compare.eq', 'count', t.c(1, 'u64'))
    checked = t.op('u64', 'select', single, minimum(length, t.c(RW_MAX, 'u64')), length)
    valid = t.call('bool', 'uc_iovec_range', base, checked)
    remaining = t.op('u64', 'int.sub.wrap', t.c(RW_MAX, 'u64'), 'total')
    total = t.op('u64', 'int.add.wrap', 'total', minimum(length, remaining))
    following = t.op('usize', 'int.add.wrap', 'index', t.c(1))
    t.line('  branch ' + valid + ' ranges(context,' + following + ',' + total + ') fault()')
    t.line('block done(value:u64)'); t.line('  ret(value)')
    errors('fault', 'invalid'); t.line('end')

    t.line('fn uc_iovec_range(address:u64,length:u64) -> (bool) effects() entry(start)')
    t.line('block start(address:u64,length:u64)')
    inside = t.op('bool', 'compare.le', 'address', t.c(USER_MAX, 'u64'))
    room = t.op('u64', 'int.sub.wrap', t.c(USER_MAX, 'u64'), 'address')
    valid = t.op('bool', 'bool.and', inside, t.op('bool', 'compare.le', 'length', room))
    t.line('  ret(' + valid + ')'); t.line('end')

    t.line('fn uc_iovec_copy(user:mutbuf,context:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(user:mutbuf,context:mutbuf)')
    address, length, direction = (t.read('context', COPY_REQUEST_AT + offset) for offset in (24, 32, 16))
    legacy = t.op('bool', 'bool.and', t.op('bool', 'compare.ge', address, t.c(legacy_start, 'u64')),
                  t.op('bool', 'compare.lt', address, t.c(legacy_end, 'u64')))
    t.line('  branch ' + legacy + ' legacy(user,context,' + address + ',' + length + ',' + direction + ') plan(context)')
    t.line('block legacy(user:mutbuf,context:mutbuf,address:u64,length:u64,direction:u64)')
    amount = minimum('length', t.op('u64', 'int.sub.wrap', t.c(legacy_end, 'u64'), 'address'))
    offset = cast(t.op('u64', 'int.sub.wrap', 'address', t.c(legacy_start, 'u64')))
    t.line('  jump legacy_loop(user,context,' + offset + ',' + cast(amount) + ',direction,' + t.c(0) + ')')
    t.line('block legacy_loop(user:mutbuf,context:mutbuf,offset:usize,amount:usize,direction:u64,index:usize)')
    more = t.op('bool', 'compare.lt', 'index', 'amount')
    t.line('  branch ' + more + ' legacy_byte(user,context,offset,amount,direction,index) legacy_done(amount)')
    t.line('block legacy_byte(user:mutbuf,context:mutbuf,offset:usize,amount:usize,direction:u64,index:usize)')
    writing = t.op('bool', 'compare.eq', 'direction', t.c(1, 'u64'))
    user_at = t.op('usize', 'int.add.wrap', 'offset', 'index')
    stage = t.op('usize', 'int.add.wrap', t.c(stage_at), 'index')
    t.line('  branch ' + writing + ' legacy_out(user,context,offset,amount,direction,index,' + user_at + ',' + stage + ') legacy_in(user,context,offset,amount,direction,index,' + user_at + ',' + stage + ')')
    for label, source, source_at, destination, destination_at in (
        ('legacy_out', 'context', 'stage_at', 'user', 'user_at'),
        ('legacy_in', 'user', 'user_at', 'context', 'stage_at')):
        t.line('block ' + label + '(user:mutbuf,context:mutbuf,offset:usize,amount:usize,direction:u64,index:usize,user_at:usize,stage_at:usize)')
        value = t.op('u8', 'buffer.load', source, source_at)
        t.line('  _ = buffer.store(' + destination + ',' + destination_at + ',' + value + ')')
        following = t.op('usize', 'int.add.wrap', 'index', t.c(1))
        t.line('  jump legacy_loop(user,context,offset,amount,direction,' + following + ')')
    t.line('block legacy_done(amount:usize)'); t.line('  ret(' + cast('amount', 'u64') + ')')
    t.line('block plan(context:mutbuf)')
    request = t.borrow('readbuf', 'context', COPY_REQUEST_AT, COPY_REQUEST_BYTES)
    owners = t.borrow('readbuf', 'context', 0, owner_bytes)
    plan = t.borrow('mutbuf', 'context', COPY_PLAN_AT, COPY_PLAN_BYTES)
    result = t.call('u64', 'native_disk_init_usercopy_plan', request, owners, plan); t.end(request, owners, plan)
    valid = t.op('bool', 'compare.eq', result, t.c(0, 'u64'))
    t.line('  branch ' + valid + ' bound(context) failed(' + result + ')')
    t.line('block failed(error:u64)')
    fault = t.op('bool', 'compare.eq', 'error', t.c((-14) & U64, 'u64'))
    t.line('  branch ' + fault + ' fault() internal()')
    t.line('block bound(context:mutbuf)')
    valid = t.op('bool', 'compare.le', t.read('context', COPY_PLAN_AT + 40), t.read('context', COPY_REQUEST_AT + 32))
    t.line('  branch ' + valid + ' transfer(context) internal()')
    t.line('block transfer(context:mutbuf)')
    plan = t.borrow('readbuf', 'context', COPY_PLAN_AT, COPY_PLAN_BYTES)
    owners = t.borrow('readbuf', 'context', 0, owner_bytes)
    stage = t.borrow('mutbuf', 'context', stage_at, 4096)
    copied = t.call('u64', 'native_disk_init_usercopy', plan, owners, stage); t.end(plan, owners, stage)
    exact = t.op('bool', 'compare.eq', copied, t.read('context', COPY_PLAN_AT + 40))
    t.line('  branch ' + exact + ' done(' + copied + ') internal()')
    t.line('block done(value:u64)'); t.line('  ret(value)')
    errors('fault', 'internal'); t.line('end')

    t.line('fn uc_iovec_memcpy(context:mutbuf,source:usize,destination:usize,count:usize) -> (u32) effects(read,write,trap) entry(start)')
    t.line('block start(context:mutbuf,source:usize,destination:usize,count:usize)')
    t.line('  jump loop(context,source,destination,count,' + t.c(0) + ')')
    t.line('block loop(context:mutbuf,source:usize,destination:usize,count:usize,index:usize)')
    more = t.op('bool', 'compare.lt', 'index', 'count')
    t.line('  branch ' + more + ' byte(context,source,destination,count,index) done()')
    t.line('block byte(context:mutbuf,source:usize,destination:usize,count:usize,index:usize)')
    value = t.op('u8', 'buffer.load', 'context', t.op('usize', 'int.add.wrap', 'source', 'index'))
    target = t.op('usize', 'int.add.wrap', 'destination', 'index')
    t.line('  _ = buffer.store(context,' + target + ',' + value + ')')
    following = t.op('usize', 'int.add.wrap', 'index', t.c(1))
    t.line('  jump loop(context,source,destination,count,' + following + ')')
    t.line('block done()'); t.line('  ret(' + t.c(0, 'u32') + ')'); t.line('end')

    t.line('fn uc_iovec_data(user:mutbuf,context:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(user:mutbuf,context:mutbuf)')
    t.line('  jump loop(user,context,' + t.c(0) + ',' + t.c(0, 'u64') + ')')
    t.line('block loop(user:mutbuf,context:mutbuf,index:usize,done:u64)')
    complete = t.op('bool', 'compare.eq', 'done', t.read('context', CONTROL_AT + 16))
    t.line('  branch ' + complete + ' returned(done) vector(user,context,index,done)')
    t.line('block vector(user:mutbuf,context:mutbuf,index:usize,done:u64)')
    valid = t.op('bool', 'compare.lt', cast('index', 'u64'), t.read('context', CONTROL_AT))
    t.line('  branch ' + valid + ' entry(user,context,index,done) internal()')
    t.line('block entry(user:mutbuf,context:mutbuf,index:usize,done:u64)')
    at = t.op('usize', 'int.add.wrap', t.c(TABLE_AT), t.op('usize', 'int.mul.wrap', 'index', t.c(16)))
    address = read_at('context', at)
    length = read_at('context', t.op('usize', 'int.add.wrap', at, t.c(8)))
    needed = minimum(length, t.op('u64', 'int.sub.wrap', t.read('context', CONTROL_AT + 16), 'done'))
    nonempty = t.op('bool', 'compare.ne', needed, t.c(0, 'u64'))
    following = t.op('usize', 'int.add.wrap', 'index', t.c(1))
    t.line('  branch ' + nonempty + ' request(user,context,index,done,' + address + ',' + needed + ') loop(user,context,' + following + ',done)')
    t.line('block request(user:mutbuf,context:mutbuf,index:usize,done:u64,address:u64,needed:u64)')
    reading = is_reading('context')
    copy_request('context', 'address', 'needed', t.op('u64', 'select', reading, t.c(1, 'u64'), t.c(0, 'u64')))
    t.line('  branch ' + reading + ' read(user,context,index,done,needed) transfer(user,context,index,done,needed)')
    t.line('block read(user:mutbuf,context:mutbuf,index:usize,done:u64,needed:u64)')
    move('context', t.op('usize', 'int.add.wrap', t.c(PAYLOAD_AT), cast('done')), t.c(stage_at), cast('needed'))
    t.line('  jump transfer(user,context,index,done,needed)')
    t.line('block transfer(user:mutbuf,context:mutbuf,index:usize,done:u64,needed:u64)')
    copied = t.call('u64', 'uc_iovec_copy', 'user', 'context')
    valid = t.op('bool', 'compare.le', copied, 'needed')
    t.line('  branch ' + valid + ' captured(user,context,index,done,needed,' + copied + ') failed(done,' + copied + ')')
    t.line('block failed(done:u64,error:u64)')
    fault = t.op('bool', 'compare.eq', 'error', t.c((-14) & U64, 'u64'))
    t.line('  branch ' + fault + ' returned(done) returned(error)')
    t.line('block captured(user:mutbuf,context:mutbuf,index:usize,done:u64,needed:u64,copied:u64)')
    writing = t.op('bool', 'compare.eq', is_reading('context'), t.c(False, 'bool'))
    t.line('  branch ' + writing + ' retain(user,context,index,done,needed,copied) advance(user,context,index,done,needed,copied)')
    t.line('block retain(user:mutbuf,context:mutbuf,index:usize,done:u64,needed:u64,copied:u64)')
    move('context', t.c(stage_at), t.op('usize', 'int.add.wrap', t.c(PAYLOAD_AT), cast('done')), cast('copied'))
    t.line('  jump advance(user,context,index,done,needed,copied)')
    t.line('block advance(user:mutbuf,context:mutbuf,index:usize,done:u64,needed:u64,copied:u64)')
    total = t.op('u64', 'int.add.wrap', 'done', 'copied')
    complete = t.op('bool', 'compare.eq', 'needed', 'copied')
    following = t.op('usize', 'int.add.wrap', 'index', t.c(1))
    t.line('  branch ' + complete + ' loop(user,context,' + following + ',' + total + ') returned(' + total + ')')
    t.line('block returned(value:u64)'); t.line('  ret(value)')
    errors('internal'); t.line('end')

    t.line('fn uc_iovec_commit(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(context:mutbuf)')
    t.line('  branch ' + is_v2('context') + ' rwf(context) scalar(context)')
    t.line('block rwf(context:mutbuf)')
    t.line('  ret(' + t.call('u64', 'uc_rwf_commit', 'context') + ')')
    t.line('block scalar(context:mutbuf)')
    t.line('  branch ' + is_positional('context') + ' positioned(context) sequential(context)')
    t.line('block sequential(context:mutbuf)')
    t.line('  branch ' + is_reading('context') + ' read(context) write(context)')
    for label, provider in (('read', 'vfs_read_commit'), ('write', 'native_vfs_write_commit'),
                            ('positioned', 'vfs_pio_commit')):
        t.line('block ' + label + '(context:mutbuf)')
        request = t.borrow('mutbuf', 'context', SCALAR_AT, SCALAR_BYTES)
        stage = t.borrow('mutbuf', 'context', stage_at, 4096)
        state = t.borrow('mutbuf', 'context', state_at, 9024)
        result = t.call('u64', provider, request, stage, state); t.end(request, stage, state)
        t.line('  ret(' + result + ')')
    t.line('end')
    return t.text() + piov2.body(Text, frame, dict(scalar=SCALAR_AT))
