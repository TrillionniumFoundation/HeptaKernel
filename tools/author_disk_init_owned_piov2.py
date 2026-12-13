#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author owned-buffer RWF coordination using the retained file transaction owners.

The private transaction is the same 48-byte request, 4,232-byte owner plan and
4,128-byte RAM reply used by the ordinary preadv2 composition. User addresses
never reach these owners: the existing owned-vector importer and copy terminal
capture and transfer the buffers before the transaction publishes one prefix.
"""
from __future__ import annotations

CONTEXT_BYTES = 122880
TRANSACTION_AT, TRANSACTION_BYTES = 106496, 8408
RAM_REQUEST_AT, RAM_REQUEST_BYTES = 114904, 4128
OWNER_REQUEST_BYTES = 48
OWNER_PLAN_AT, OWNER_PLAN_BYTES = TRANSACTION_AT + 48, 4232
RAM_WORK_AT, RAM_WORK_BYTES = TRANSACTION_AT + 144, 4120
RAM_REPLY_AT, RAM_REPLY_BYTES = TRANSACTION_AT + 4280, 4128
REGIONS = {
    'rwf_transaction': dict(offset=TRANSACTION_AT, bytes=TRANSACTION_BYTES),
    'rwf_ram_request': dict(offset=RAM_REQUEST_AT, bytes=RAM_REQUEST_BYTES),
}
FUNCTIONS = {
    'uc_rwf_flags', 'uc_rwf_prepare', 'uc_rwf_admit', 'uc_rwf_ram',
    'uc_rwf_ram_exact', 'uc_rwf_commit', 'uc_rwf_publish',
    'uc_rwf_publish_exact', 'uc_rwf_fault_hole',
}
U64 = (1 << 64) - 1


def body(Text, frame, vector):
    t = Text()
    stage, request, state = (frame[key] for key in ('stage', 'request', 'state'))
    scalar = vector['scalar']

    def cast(value, kind='usize'):
        return t.value(kind, 'int.cast(' + value + ') {"mode":"wrap"}')

    def minimum(a, b):
        return t.op('u64', 'select', t.op('bool', 'compare.lt', a, b), a, b)

    def reading(root):
        nr = t.read(root, scalar)
        return t.op('bool', 'bool.or', t.op('bool', 'compare.eq', nr, t.c(0, 'u64')),
                    t.op('bool', 'compare.eq', nr, t.c(17, 'u64')))

    def move(root, source, destination, amount):
        return t.call('u32', 'uc_iovec_memcpy', root, t.c(source), t.c(destination), amount)

    def widen(value):
        word = cast(value, 'u64')
        negative = t.op('bool', 'compare.ne', t.op('u64', 'bit.and', word,
                        t.c(1 << 31, 'u64')), t.c(0, 'u64'))
        extension = t.op('u64', 'select', negative, t.c(0xffffffff00000000, 'u64'), t.c(0, 'u64'))
        return t.op('u64', 'bit.or', word, extension)

    def returned():
        t.line('block returned(value:u64)')
        t.line('  ret(value)')

    def errors(*names):
        for name, code in (('internal', 5), ('fault', 14), ('invalid', 22),
                           ('no_space', 28), ('unsupported', 95)):
            if name in names:
                t.line('block ' + name + '()')
                t.line('  ret(' + t.c((-code) & U64, 'u64') + ')')

    t.line('fn uc_rwf_flags(flags:u64) -> (u64) effects() entry(start)')
    t.line('block start(flags:u64)')
    known = t.op('bool', 'compare.eq', t.op('u64', 'bit.and', 'flags', t.c(0x1ff, 'u64')), 'flags')
    t.line('  branch ' + known + ' pair(flags) unsupported()')
    t.line('block pair(flags:u64)')
    conflict = t.op('bool', 'compare.eq', t.op('u64', 'bit.and', 'flags', t.c(0x30, 'u64')), t.c(0x30, 'u64'))
    t.line('  branch ' + conflict + ' invalid() capabilities(flags)')
    t.line('block capabilities(flags:u64)')
    available = t.op('bool', 'compare.eq', t.op('u64', 'bit.and', 'flags', t.c(0xc8, 'u64')), t.c(0, 'u64'))
    t.line('  branch ' + available + ' done() unsupported()')
    t.line('block done()'); t.line('  ret(' + t.c(0, 'u64') + ')')
    errors('invalid', 'unsupported'); t.line('end')

    t.line('fn uc_rwf_prepare(context:mutbuf,count:u64) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(context:mutbuf,count:u64)')
    values = [t.c(0, 'u64'), t.op('u64', 'select', reading('context'), t.c(5, 'u64'), t.c(6, 'u64')),
              t.op('u64', 'bit.and', t.read('context', request + 24), t.c(0xffffffff, 'u64')),
              'count', t.read('context', request + 64),
              t.op('u64', 'bit.and', t.read('context', request + 56), t.c(0xffffffff, 'u64'))]
    for index, value in enumerate(values):
        t.write('context', TRANSACTION_AT + index * 8, value)
    q = t.borrow('readbuf', 'context', TRANSACTION_AT, OWNER_REQUEST_BYTES)
    plan = t.borrow('mutbuf', 'context', OWNER_PLAN_AT, OWNER_PLAN_BYTES)
    canonical = t.borrow('mutbuf', 'context', state, 8992)
    result = t.call('u32', 'open_owner_rwf', q, plan, canonical); t.end(q, plan, canonical)
    good = t.op('bool', 'compare.eq', result, t.c(0, 'u32'))
    t.line('  branch ' + good + ' reply(context) internal()')
    t.line('block reply(context:mutbuf)')
    t.line('  ret(' + t.read('context', OWNER_PLAN_AT + 8) + ')')
    errors('internal'); t.line('end')

    t.line('fn uc_rwf_admit(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(context:mutbuf)')
    flags = t.op('u64', 'bit.and', t.read('context', request + 56), t.c(0xffffffff, 'u64'))
    result = t.call('u64', 'uc_rwf_flags', flags)
    good = t.op('bool', 'compare.eq', result, t.c(0, 'u64'))
    t.line('  branch ' + good + ' prepare(context) returned(' + result + ')')
    t.line('block prepare(context:mutbuf)')
    result = t.call('u64', 'uc_rwf_prepare', 'context', t.read('context', scalar + 40))
    good = t.op('bool', 'compare.eq', result, t.c(0, 'u64'))
    t.line('  branch ' + good + ' select(context) returned(' + result + ')')
    t.line('block select(context:mutbuf)')
    t.line('  branch ' + reading('context') + ' read(context) write(context)')
    t.line('block read(context:mutbuf)')
    amount = t.call('u64', 'uc_rwf_ram', 'context', t.read('context', scalar + 40))
    good = t.op('bool', 'compare.le', amount, t.read('context', scalar + 40))
    t.line('  branch ' + good + ' stage(context,' + amount + ') returned(' + amount + ')')
    t.line('block stage(context:mutbuf,amount:u64)')
    move('context', RAM_REPLY_AT + 32, stage, cast('amount'))
    t.line('  ret(amount)')
    t.line('block write(context:mutbuf)')
    position = t.read('context', OWNER_PLAN_AT + 16)
    fits = t.op('bool', 'compare.lt', position, t.c(4096, 'u64'))
    t.line('  branch ' + fits + ' capacity(context,' + position + ') no_space()')
    t.line('block capacity(context:mutbuf,position:u64)')
    room = t.op('u64', 'int.sub.wrap', t.c(4096, 'u64'), 'position')
    amount = minimum(t.read('context', scalar + 40), room)
    generation_ok = t.op('bool', 'compare.lt', t.read('context', TRANSACTION_AT + 136), t.c(U64, 'u64'))
    t.line('  branch ' + generation_ok + ' returned(' + amount + ') internal()')
    returned(); errors('no_space', 'internal'); t.line('end')

    t.line('fn uc_rwf_ram(context:mutbuf,count:u64) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(context:mutbuf,count:u64)')
    values = [t.op('u64', 'select', reading('context'), t.c(7, 'u64'), t.c(8, 'u64')),
              t.read('context', TRANSACTION_AT + 136), 'count',
              t.read('context', OWNER_PLAN_AT + 16)]
    for index, value in enumerate(values):
        t.write('context', RAM_REQUEST_AT + index * 8, value)
    t.line('  branch ' + reading('context') + ' call(context,count,' + t.c(32) + ') write(context,count)')
    t.line('block write(context:mutbuf,count:u64)')
    move('context', stage, RAM_REQUEST_AT + 32, cast('count'))
    size = t.op('usize', 'int.add.wrap', t.c(32), cast('count'))
    t.line('  jump call(context,count,' + size + ')')
    t.line('block call(context:mutbuf,count:u64,size:usize)')
    q = t.borrow('readbuf', 'context', RAM_REQUEST_AT, RAM_REQUEST_BYTES)
    reply = t.borrow('mutbuf', 'context', RAM_REPLY_AT, RAM_REPLY_BYTES)
    work = t.borrow('mutbuf', 'context', RAM_WORK_AT, RAM_WORK_BYTES)
    result = t.call('u32', 'uc_rwf_ram_exact', q, reply, work, 'size'); t.end(q, reply, work)
    good = t.op('bool', 'compare.eq', result, t.c(0, 'u32'))
    t.line('  branch ' + good + ' response(context,count) internal()')
    t.line('block response(context:mutbuf,count:u64)')
    status = t.read('context', RAM_REPLY_AT)
    good = t.op('bool', 'compare.eq', status, t.c(0, 'u64'))
    t.line('  branch ' + good + ' amount(context,count) internal()')
    t.line('block amount(context:mutbuf,count:u64)')
    amount = t.read('context', RAM_REPLY_AT + 8)
    good = t.op('bool', 'compare.le', amount, 'count')
    t.line('  branch ' + good + ' returned(' + amount + ') internal()')
    returned(); errors('internal'); t.line('end')

    t.line('fn uc_rwf_ram_exact(request:readbuf,reply:mutbuf,work:mutbuf,size:usize) -> (u32) effects(read,write,trap) entry(start)')
    t.line('block start(request:readbuf,reply:mutbuf,work:mutbuf,size:usize)')
    exact = t.value('readbuf', 'borrow.read_range(request,' + t.c(0) + ',size)')
    result = t.call('u32', 'ram_file_positional', exact, 'reply', 'work'); t.end(exact)
    t.line('  ret(' + result + ')'); t.line('end')

    t.line('fn uc_rwf_commit(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(context:mutbuf)')
    count = t.read('context', scalar + 128)
    empty = t.op('bool', 'compare.eq', count, t.c(0, 'u64'))
    t.line('  branch ' + empty + ' fault_hole(context) prepare(context,' + count + ')')
    t.line('block fault_hole(context:mutbuf)')
    result = t.call('u64', 'uc_rwf_fault_hole', 'context')
    t.line('  ret(' + result + ')')
    t.line('block prepare(context:mutbuf,count:u64)')
    result = t.call('u64', 'uc_rwf_prepare', 'context', 'count')
    good = t.op('bool', 'compare.eq', result, t.c(0, 'u64'))
    t.line('  branch ' + good + ' ram(context,count) returned(' + result + ')')
    t.line('block ram(context:mutbuf,count:u64)')
    result = t.call('u64', 'uc_rwf_ram', 'context', 'count')
    good = t.op('bool', 'compare.eq', result, 'count')
    t.line('  branch ' + good + ' publish(context,count) internal()')
    t.line('block publish(context:mutbuf,count:u64)')
    result = t.call('u64', 'uc_rwf_publish', 'context', cast('count'))
    t.line('  ret(' + result + ')')
    returned(); errors('internal'); t.line('end')

    t.line('fn uc_rwf_publish(context:mutbuf,count:usize) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(context:mutbuf,count:usize)')
    t.write('context', TRANSACTION_AT, t.c(2, 'u64'))
    q = t.borrow('readbuf', 'context', TRANSACTION_AT, TRANSACTION_BYTES)
    flat = t.borrow('mutbuf', 'context', stage, 4096)
    canonical = t.borrow('mutbuf', 'context', state, 8992)
    result = t.call('u32', 'uc_rwf_publish_exact', q, flat, canonical, 'count'); t.end(q, flat, canonical)
    t.line('  ret(' + widen(result) + ')'); t.line('end')

    t.line('fn uc_rwf_publish_exact(transaction:readbuf,flat:mutbuf,state:mutbuf,count:usize) -> (u32) effects(read,write,trap) entry(start)')
    t.line('block start(transaction:readbuf,flat:mutbuf,state:mutbuf,count:usize)')
    exact = t.value('mutbuf', 'borrow.mut_range(flat,' + t.c(0) + ',count)')
    result = t.call('u32', 'open_owner_rwf', 'transaction', exact, 'state'); t.end(exact)
    t.line('  ret(' + result + ')'); t.line('end')

    # The file owners publish successful prefixes. A copy fault with no bytes
    # has a separate shmem gap effect, already present in the scalar adapters.
    # Use the admitted RWF position instead of consulting persistent O_APPEND.
    t.line('fn uc_rwf_fault_hole(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(context:mutbuf)')
    t.line('  branch ' + reading('context') + ' fault() extent(context)')
    t.line('block extent(context:mutbuf)')
    position = t.read('context', OWNER_PLAN_AT + 16)
    size = t.read('context', TRANSACTION_AT + 152)
    extends = t.op('bool', 'compare.gt', position, size)
    t.line('  branch ' + extends + ' locate(context,' + size + ',' + position + ') fault()')
    t.line('block locate(context:mutbuf,size:u64,position:u64)')
    inode = t.read('context', TRANSACTION_AT + 104)
    index = t.op('u64', 'int.sub.wrap', inode, t.c(1, 'u64'))
    offset = t.op('usize', 'int.add.wrap', t.c(state + 768), cast(t.op('u64', 'int.mul.wrap', index, t.c(4112, 'u64'))))
    t.line('  jump gap(context,' + offset + ',size,position)')
    t.line('block gap(context:mutbuf,inode:usize,index:u64,position:u64)')
    more = t.op('bool', 'compare.lt', 'index', 'position')
    t.line('  branch ' + more + ' byte(context,inode,index,position) metadata(context,inode,position)')
    t.line('block byte(context:mutbuf,inode:usize,index:u64,position:u64)')
    at = t.op('usize', 'int.add.wrap', 'inode', t.op('usize', 'int.add.wrap', t.c(16), cast('index')))
    t.line('  _ = buffer.store(context,' + at + ',' + t.c(0, 'u8') + ')')
    following = t.op('u64', 'int.add.wrap', 'index', t.c(1, 'u64'))
    t.line('  jump gap(context,inode,' + following + ',position)')
    t.line('block metadata(context:mutbuf,inode:usize,position:u64)')
    generation = t.call('u64', 'uc_frame_read_frame', 'context', 'inode')
    next_generation = t.op('u64', 'int.add.wrap', generation, t.c(1, 'u64'))
    t.call('u32', 'uc_frame_write_word', 'context', 'inode', next_generation)
    size_at = t.op('usize', 'int.add.wrap', 'inode', t.c(8))
    t.call('u32', 'uc_frame_write_word', 'context', size_at, 'position')
    t.line('  jump fault()')
    errors('fault'); t.line('end')
    return t.text()
