#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author shared anonymous/heap user-copy plans over ordinary byte views.

The native compiler emits all machine code. The unchanged combined ownership
provider authenticates one PMM occupied set. No physical pointer is followed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_resource_layout as resource_layout

if sys.flags.optimize or not __debug__:
    raise SystemExit('User-copy planner authoring requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_shared_usercopy_plan.hepta'
ABI = ROOT / 'compatibility/disk-init-shared-usercopy-plan-abi.json'
EXPORT = 'native_disk_init_shared_usercopy_plan'
IMPORT = 'native_disk_init_combined_ownership'
MASK = (1 << 64) - 1
NX = 1 << 63
REQUEST_MAGIC = int.from_bytes(b'HKUCQ001', 'little')
PLAN_MAGIC = int.from_bytes(b'HKUCP002', 'little')
CONFIG_MAGIC = int.from_bytes(b'HKVMC002', 'little')
STATE_MAGIC = int.from_bytes(b'HKVMR002', 'little')
HEAP_BASE, HEAP_END = 0x40008000, 0x40048000
V2_CONFIG_WORDS = {0:CONFIG_MAGIC,8:2,184:752,192:8736,200:16928,
                   208:2048,216:24576,224:HEAP_BASE,232:HEAP_END,240:5184,248:0}
BRK_SOURCE = ROOT / 'src/disk_init_brk_plan.hepta'
BRK_ABI = ROOT / 'compatibility/disk-init-brk-plan-abi.json'
BRK_RETAINED = ('brk_valid_state','brk_read_word')
ORIGINAL_PLAN = ROOT / 'src/disk_init_usercopy_plan.hepta'
ORIGINAL_PLAN_ABI = ROOT / 'compatibility/disk-init-usercopy-plan-abi.json'
ORIGINAL_PLAN_AUTHOR = ROOT / 'tools/author_disk_init_usercopy_plan.py'
PUBLISHED_COMMIT = '8ea465dc4834a4c7f392eb6ed07c77f8955045bb'
ORIGINALS = {
    'coordinator': ROOT / 'src/disk_init_anon_coordinator.hepta',
    'paging': ROOT / 'src/disk_init_user_paging.hepta',
}
ORIGINAL_SHA256 = {
    'coordinator': '08acd1e2d07f82b5c0512dee834b3d6fa1fee5bdd45f427a6d739de8d14419b2',
    'paging': '401a73847fe6d7781deb2f976c79a51b48b7e1160a73e39126a1d6fde37df808',
}
RETAINED = {
    'coordinator': ('ac_numeric', 'ac_disjoint',
                    'ac_table_matches', 'ac_read', 'ac_write'),
    'paging': ('paging_request', 'paging_claim_valid', 'paging_extent',
               'paging_disjoint', 'paging_read'),
}
sha = lambda data: hashlib.sha256(data).hexdigest()


def functions(data):
    found = re.findall(rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)', data, re.M | re.S)
    result = {name.decode(): body for body, name in found}
    assert len(result) == len(found)
    return result


class Text:
    def __init__(self):
        self.lines = []
        self.serial = 0

    def line(self, text):
        self.lines.append(text)

    def value(self, kind, expression):
        self.serial += 1
        name = 'uc_v' + str(self.serial)
        self.line('  ' + name + ':' + kind + ' = ' + expression)
        return name

    def c(self, value, kind='u64'):
        return self.value(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))

    def op(self, kind, operation, *values):
        return self.value(kind, operation + '(' + ','.join(values) + ')')

    def call(self, kind, name, *values):
        return self.value(kind, 'call(' + ','.join(values) + ') ' +
                          json.dumps({'function': name}, separators=(',', ':')))

    def read(self, root, offset):
        return self.call('u64', 'ac_read', root,
                         self.c(offset) if isinstance(offset, int) else offset, self.c(8))

    def write(self, root, offset, value):
        return self.call('u64', 'ac_write', root,
                         self.c(offset) if isinstance(offset, int) else offset, value)

    def borrow(self, root, offset, size):
        return self.op('readbuf', 'borrow.read_range', root,
                       self.c(offset, 'usize'), self.c(size, 'usize'))

    def end(self, *loans):
        for loan in loans:
            self.line('  _ = loan.end(' + loan + ')')

    def all(self, values):
        result = values[0]
        for value in values[1:]:
            result = self.op('bool', 'bool.and', result, value)
        return result

    def eq(self, value, constant):
        return self.op('bool', 'compare.eq', value, self.c(constant))

    def between(self, value, start, end):
        return self.all([self.op('bool', 'compare.ge', value, self.c(start)),
                         self.op('bool', 'compare.lt', value, self.c(end))])

    def text(self):
        return ('\n'.join(self.lines) + '\n').encode()


def owner_admission(t):
    t.line('fn uc_owners(owners:readbuf) -> (bool) effects(read,trap) entry(start)')
    t.line('block start(owners:readbuf)')
    context = t.borrow('owners', 0, 40960)
    pool = t.borrow('owners', 40960, 12288)
    claim = t.borrow('owners', 53312, 12288)
    config_ok = t.call('bool', 'ac_config', context)
    state_ok = t.call('bool', 'ac_state', pool, claim, context)
    t.end(claim, pool, context)
    base = t.read('owners', 64)
    end = t.read('owners', 24)
    table_base = t.read('owners', 32)
    copy_base = t.read('owners', 53304)
    geometry = [config_ok, state_ok,
        t.op('bool', 'compare.eq', t.read('owners', 128),
             t.op('u64', 'int.add.wrap', base, t.c(40960))),
        t.op('bool', 'compare.eq', t.read('owners', 144),
             t.op('u64', 'int.add.wrap', base, t.c(53312))),
        t.op('bool', 'compare.le', t.op('u64', 'int.add.wrap', base, t.c(65600)), end),
        t.op('bool', 'compare.eq', t.read('owners', 53256), t.read('owners', 16)),
        t.op('bool', 'compare.eq', t.read('owners', 53264), end),
        t.op('bool', 'compare.eq', t.read('owners', 53272), table_base),
        t.call('bool', 'ac_disjoint', base, t.c(65600), table_base, t.c(24576)),
        t.call('bool', 'ac_disjoint', base, t.c(65600), copy_base, t.c(8192))]
    paging = t.borrow('owners', 53248, 320)
    geometry.append(t.call('bool', 'paging_request', paging))
    t.end(paging)
    good = t.all(geometry)
    t.line('  branch ' + good + ' ownership(owners) no()')
    t.line('block ownership(oowners:readbuf)')
    pool = t.borrow('oowners', 40960, 12288)
    claim = t.borrow('oowners', 53312, 12288)
    live = t.borrow('oowners', 4096, 5184)
    status = t.call('u64', IMPORT, pool, claim, live)
    t.end(live, claim, pool)
    good = t.eq(status, 0)
    t.line('  branch ' + good + ' active(oowners) no()')
    t.line('block active(aowners:readbuf)')
    first = t.eq(t.read('aowners', 280), 0)
    t.line('  branch ' + first + ' table_a(aowners) table_b(aowners)')
    for name, at in [('a', 32768), ('b', 36864)]:
        root = 't' + name + 'owners'
        t.line('block table_' + name + '(' + root + ':readbuf)')
        book = t.borrow(root, 8192, 544)
        table = t.borrow(root, at, 4096)
        matches = t.call('bool', 'ac_table_matches', book, table)
        t.end(table, book)
        t.line('  ret(' + matches + ')')
    t.line('block no()')
    t.line('  ret(' + t.c(False, 'bool') + ')')
    t.line('end')


def page_resolution(t):
    t.line('fn uc_initial_index(page:u64) -> (u64) effects(trap) entry(start)')
    t.line('block start(page:u64)')
    code = t.eq('page', 0x40000000)
    t.line('  branch ' + code + ' code() other(page)')
    t.line('block code()')
    t.line('  ret(' + t.c(1) + ')')
    t.line('block other(opage:u64)')
    stack = t.eq('opage', 0x40002000)
    t.line('  branch ' + stack + ' stack() data(opage)')
    t.line('block stack()')
    t.line('  ret(' + t.c(0) + ')')
    t.line('block data(dpage:u64)')
    data = t.between('dpage', 0x40004000, 0x40008000)
    t.line('  branch ' + data + ' index(dpage) hole()')
    t.line('block index(ipage:u64)')
    index = t.op('u64', 'int.add.wrap', t.c(2), t.op('u64', 'int.shr.checked',
                  t.op('u64', 'int.sub.wrap', 'ipage', t.c(0x40004000)), t.c(12)))
    t.line('  ret(' + index + ')')
    t.line('block hole()')
    t.line('  ret(' + t.c(MASK) + ')')
    t.line('end')

    t.line('fn uc_page(owners:readbuf,address:u64,direction:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(owners:readbuf,address:u64,direction:u64)')
    page = t.op('u64', 'bit.and', 'address', t.c(MASK ^ 4095))
    initial = t.between(page, 0x40000000, 0x40008000)
    t.line('  branch ' + initial + ' initial(owners,' + page + ',direction) heap(owners,' + page + ',direction)')
    t.line('block initial(iowners:readbuf,ipage:u64,idirection:u64)')
    index = t.call('u64', 'uc_initial_index', 'ipage')
    mapped = t.op('bool', 'compare.lt', index, t.c(6))
    t.line('  branch ' + mapped + ' initial_mapped(iowners,' + index + ',idirection) absent()')
    t.line('block initial_mapped(mowners:readbuf,mindex:u64,mdirection:u64)')
    at = t.op('u64', 'int.add.wrap', t.c(53440), t.op('u64', 'int.mul.wrap', 'mindex', t.c(8)))
    pa = t.read('mowners', at)
    code = t.eq('mindex', 1)
    flags = t.op('u64', 'select', code, t.c(5), t.c(NX | 7))
    pte = t.op('u64', 'bit.or', pa, flags)
    readable = t.eq('mdirection', 0)
    writable = t.op('bool', 'compare.ne', 'mindex', t.c(1))
    allowed = t.op('bool', 'bool.or', readable, writable)
    result = t.op('u64', 'select', allowed, pte, t.c(0))
    t.line('  ret(' + result + ')')
    t.line('block heap(howners:readbuf,hpage:u64,hdirection:u64)')
    heap = t.between('hpage', HEAP_BASE, HEAP_END)
    t.line('  branch ' + heap + ' heap_mapped(howners,hpage) anonymous(howners,hpage,hdirection)')
    t.line('block heap_mapped(powners:readbuf,ppage:u64)')
    index = t.op('u64', 'int.shr.checked',
                 t.op('u64', 'int.sub.wrap', 'ppage', t.c(HEAP_BASE)), t.c(12))
    at = t.op('u64', 'int.add.wrap', t.c(8768),
              t.op('u64', 'int.mul.wrap', index, t.c(8)))
    physical = t.read('powners', at)
    mapped = t.op('bool', 'compare.ne', physical, t.c(0))
    expected = t.op('u64', 'bit.or', physical, t.c(NX | 7))
    t.line('  ret(' + t.op('u64', 'select', mapped, expected, t.c(0)) + ')')
    t.line('block anonymous(aowners:readbuf,apage:u64,adirection:u64)')
    within = t.between('apage', 0x40200000, 0x40240000)
    t.line('  branch ' + within + ' anonymous_mapped(aowners,apage,adirection) absent()')
    t.line('block anonymous_mapped(nowners:readbuf,npage:u64,ndirection:u64)')
    index = t.op('u64', 'int.shr.checked', t.op('u64', 'int.sub.wrap', 'npage', t.c(0x40200000)), t.c(12))
    active_a = t.eq(t.read('nowners', 280), 0)
    table = t.op('u64', 'select', active_a, t.c(32768), t.c(36864))
    at = t.op('u64', 'int.add.wrap', table, t.op('u64', 'int.mul.wrap', index, t.c(8)))
    pte = t.op('u64', 'bit.and', t.read('nowners', at), t.c(MASK ^ 0x60))
    present = t.eq(t.op('u64', 'bit.and', pte, t.c(1)), 1)
    readable = t.eq('ndirection', 0)
    writable = t.eq(t.op('u64', 'bit.and', pte, t.c(2)), 2)
    allowed = t.all([present, t.op('bool', 'bool.or', readable, writable)])
    result = t.op('u64', 'select', allowed, pte, t.c(0))
    t.line('  ret(' + result + ')')
    t.line('block absent()')
    t.line('  ret(' + t.c(0) + ')')
    t.line('end')


def publication(t):
    t.line('fn uc_record(plan:mutbuf,at:u64,page:u64,pte:u64,offset:u64,count:u64,stage:u64) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(plan:mutbuf,at:u64,page:u64,pte:u64,offset:u64,count:u64,stage:u64)')
    anonymous = t.between('page', 0x40200000, 0x40240000)
    heap = t.between('page', HEAP_BASE, HEAP_END)
    ordinary_kind = t.op('u64', 'select', anonymous, t.c(1), t.c(0))
    kind = t.op('u64', 'select', heap, t.c(2), ordinary_kind)
    initial_index = t.call('u64', 'uc_initial_index', 'page')
    anon_index = t.op('u64', 'int.shr.checked',
                     t.op('u64', 'int.sub.wrap', 'page', t.c(0x40200000)), t.c(12))
    ordinary_index = t.op('u64', 'select', anonymous, anon_index, initial_index)
    heap_index = t.op('u64', 'int.shr.checked',
                     t.op('u64', 'int.sub.wrap', 'page', t.c(HEAP_BASE)), t.c(12))
    index = t.op('u64', 'select', heap, heap_index, ordinary_index)
    physical = t.op('u64', 'bit.and', 'pte', t.c(0x000ffffffffff000))
    words = ['page', physical, 'offset', 'count', 'stage', kind, index, 'pte']
    for i, word in enumerate(words):
        t.write('plan', t.op('u64', 'int.add.wrap', 'at', t.c(i * 8)), word)
    t.line('  ret(' + t.c(0) + ')')
    t.line('end')

    t.line('fn uc_publish(plan:mutbuf,direction:u64,address:u64,count:u64,prefix:u64,first_pte:u64,second_pte:u64,generation:u64) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(plan:mutbuf,direction:u64,address:u64,count:u64,prefix:u64,first_pte:u64,second_pte:u64,generation:u64)')
    zero = t.c(0)
    offset = t.op('u64', 'bit.and', 'address', t.c(4095))
    room = t.op('u64', 'int.sub.wrap', t.c(4096), offset)
    nonempty = t.op('bool', 'compare.ne', 'prefix', zero)
    two = t.op('bool', 'compare.gt', 'prefix', room)
    segments = t.op('u64', 'select', nonempty,
                    t.op('u64', 'select', two, t.c(2), t.c(1)), zero)
    # Every admission and prefix decision preceded this first store. All writes
    # are within the admitted 192-byte output and no refusal follows them.
    for at in range(0, 192, 8):
        t.write('plan', at, zero)
    for at, value in zip(range(8, 64, 8),
                         [t.c(2), 'direction', 'address', 'count', 'prefix', segments, 'generation'], strict=True):
        t.write('plan', at, value)
    t.line('  branch ' + nonempty + ' first(plan,address,prefix,first_pte,second_pte) finish(plan)')
    t.line('block first(fplan:mutbuf,faddress:u64,fprefix:u64,fpte:u64,spte:u64)')
    page = t.op('u64', 'bit.and', 'faddress', t.c(MASK ^ 4095))
    offset = t.op('u64', 'bit.and', 'faddress', t.c(4095))
    room = t.op('u64', 'int.sub.wrap', t.c(4096), offset)
    fits = t.op('bool', 'compare.le', 'fprefix', room)
    first_count = t.op('u64', 'select', fits, 'fprefix', room)
    t.call('u64', 'uc_record', 'fplan', t.c(64), page, 'fpte', offset, first_count, t.c(0))
    rest = t.op('u64', 'int.sub.wrap', 'fprefix', first_count)
    second_page = t.op('u64', 'int.add.wrap', page, t.c(4096))
    more = t.op('bool', 'compare.gt', rest, t.c(0))
    t.line('  branch ' + more + ' second(fplan,' + second_page + ',spte,' + rest + ',' + first_count + ') finish(fplan)')
    t.line('block second(splan:mutbuf,spage:u64,second_pte_value:u64,scount:u64,sstage:u64)')
    t.call('u64', 'uc_record', 'splan', t.c(128), 'spage', 'second_pte_value', t.c(0), 'scount', 'sstage')
    t.line('  jump finish(splan)')
    t.line('block finish(done_plan:mutbuf)')
    t.write('done_plan', 0, t.c(PLAN_MAGIC))
    t.line('  ret(' + t.c(0) + ')')
    t.line('end')


def entry(t):
    t.line('fn ' + EXPORT + '(request:readbuf,owners:readbuf,plan:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(request:readbuf,owners:readbuf,plan:mutbuf)')
    shapes = [t.op('bool', 'compare.eq', t.op('usize', 'buffer.len', name), t.c(size, 'usize'))
              for name, size in [('request', 64), ('owners', 65600), ('plan', 192)]]
    t.line('  branch ' + t.all(shapes) + ' packet(request,owners,plan) invalid()')
    t.line('block packet(qrequest:readbuf,qowners:readbuf,qplan:mutbuf)')
    direction = t.read('qrequest', 16)
    address = t.read('qrequest', 24)
    count = t.read('qrequest', 32)
    fields = [t.eq(t.read('qrequest', 0), REQUEST_MAGIC),
              t.eq(t.read('qrequest', 8), 1),
              t.op('bool', 'compare.le', direction, t.c(1)),
              t.op('bool', 'compare.le', count, t.c(4096)),
              *[t.eq(t.read('qrequest', at), 0) for at in (40, 48, 56)]]
    t.line('  branch ' + t.all(fields) + ' validate(qowners,qplan,' + ','.join([direction, address, count]) + ') invalid()')
    t.line('block validate(vowners:readbuf,vplan:mutbuf,vdirection:u64,vaddress:u64,vcount:u64)')
    good = t.call('bool', 'uc_owners', 'vowners')
    t.line('  branch ' + good + ' admitted(vowners,vplan,vdirection,vaddress,vcount) broken_owner()')
    t.line('block admitted(aowners:readbuf,aplan:mutbuf,adirection:u64,aaddress:u64,acount:u64)')
    generation = t.read('aowners', 360)
    empty = t.eq('acount', 0)
    t.line('  branch ' + empty + ' empty(aplan,adirection,aaddress,acount,' + generation + ') range(aowners,aplan,adirection,aaddress,acount,' + generation + ')')
    t.line('block range(rowners:readbuf,rplan:mutbuf,rdirection:u64,raddress:u64,rcount:u64,rgeneration:u64)')
    limit = t.c(0x7ffffffff000)
    within_numeric = t.all([t.op('bool', 'compare.le', 'raddress', limit),
        t.op('bool', 'compare.le', 'rcount', t.op('u64', 'int.sub.wrap', limit, 'raddress'))])
    in_window = t.op('bool', 'bool.or', t.between('raddress', 0x40000000, 0x40048000),
                     t.between('raddress', 0x40200000, 0x40240000))
    permitted = t.all([within_numeric, in_window])
    t.line('  branch ' + permitted + ' first(rowners,rplan,rdirection,raddress,rcount,rgeneration) invalid_address()')
    t.line('block first(fowners:readbuf,fplan:mutbuf,fdirection:u64,faddress:u64,fcount:u64,fgeneration:u64)')
    first_pte = t.call('u64', 'uc_page', 'fowners', 'faddress', 'fdirection')
    allowed = t.op('bool', 'compare.ne', first_pte, t.c(0))
    t.line('  branch ' + allowed + ' prefix(fowners,fplan,fdirection,faddress,fcount,fgeneration,' + first_pte + ') empty(fplan,fdirection,faddress,fcount,fgeneration)')
    t.line('block prefix(powners:readbuf,pplan:mutbuf,pdirection:u64,paddress:u64,pcount:u64,pgeneration:u64,ppte:u64)')
    offset = t.op('u64', 'bit.and', 'paddress', t.c(4095))
    room = t.op('u64', 'int.sub.wrap', t.c(4096), offset)
    fits = t.op('bool', 'compare.le', 'pcount', room)
    first_count = t.op('u64', 'select', fits, 'pcount', room)
    remainder = t.op('u64', 'int.sub.wrap', 'pcount', first_count)
    next_address = t.op('u64', 'int.add.wrap', 'paddress', first_count)
    second_pte = t.call('u64', 'uc_page', 'powners', next_address, 'pdirection')
    second_allowed = t.all([t.op('bool', 'compare.gt', remainder, t.c(0)),
                           t.op('bool', 'compare.ne', second_pte, t.c(0))])
    second_count = t.op('u64', 'select', second_allowed, remainder, t.c(0))
    selected_pte = t.op('u64', 'select', second_allowed, second_pte, t.c(0))
    prefix = t.op('u64', 'int.add.wrap', first_count, second_count)
    result = t.call('u64', 'uc_publish', 'pplan', 'pdirection', 'paddress', 'pcount',
                    prefix, 'ppte', selected_pte, 'pgeneration')
    t.line('  ret(' + result + ')')
    t.line('block empty(eplan:mutbuf,edirection:u64,eaddress:u64,ecount:u64,egeneration:u64)')
    zero = t.c(0)
    result = t.call('u64', 'uc_publish', 'eplan', 'edirection', 'eaddress', 'ecount',
                    zero, zero, zero, 'egeneration')
    t.line('  ret(' + result + ')')
    for name, errno in [('invalid', 22), ('invalid_address', 14), ('broken_owner', 5)]:
        t.line('block ' + name + '()')
        t.line('  ret(' + t.c((-errno) & MASK) + ')')
    t.line('end')


def shared_state(t):
    """Validate counters and readable epochs before any output publication."""
    t.line('fn uc_live_count(context:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(context:readbuf,at:u64)')
    zero = t.c(0)
    t.line('  jump loop(context,at,' + zero + ',' + zero + ')')
    t.line('block loop(cx:readbuf,base:u64,i:u64,total:u64)')
    more = t.op('bool', 'compare.lt', 'i', t.c(64))
    t.line('  branch ' + more + ' slot(cx,base,i,total) done(total)')
    t.line('block slot(sx:readbuf,sbase:u64,si:u64,stotal:u64)')
    at = t.op('u64', 'int.add.wrap', 'sbase',
              t.op('u64', 'int.mul.wrap', 'si', t.c(8)))
    live = t.op('bool', 'compare.ne', t.read('sx', at), t.c(0))
    total = t.op('u64', 'int.add.wrap', 'stotal',
                 t.op('u64', 'select', live, t.c(1), t.c(0)))
    following = t.op('u64', 'int.add.wrap', 'si', t.c(1))
    t.line('  jump loop(sx,sbase,' + following + ',' + total + ')')
    t.line('block done(result:u64)')
    t.line('  ret(result)')
    t.line('end')

    t.line('fn uc_heap(context:readbuf) -> (bool) effects(read,trap) entry(start)')
    t.line('block start(context:readbuf)')
    state = t.borrow('context', 752, 64)
    valid_state = t.call('bool', 'brk_valid_state', state)
    t.end(state)
    generation = t.read('context', 8752)
    current = t.read('context', 784)
    rounded = t.op('u64', 'int.shr.checked',
                    t.op('u64', 'int.add.wrap',
                         t.op('u64', 'int.sub.wrap', current, t.c(HEAP_BASE)), t.c(4095)), t.c(12))
    initial = t.eq(generation, 1)
    initial_empty = t.op('bool', 'bool.or',
                         t.op('bool', 'bool.not', initial), t.eq(current, HEAP_BASE))
    good = t.all([valid_state,
        t.eq(t.read('context', 776), HEAP_BASE),
        t.eq(t.read('context', 800), HEAP_BASE),
        t.eq(t.read('context', 808), HEAP_END),
        t.op('bool', 'compare.ge', generation, t.c(1)),
        t.op('bool', 'compare.le', generation, t.read('context', 768)),
        t.op('bool', 'compare.eq', rounded, t.read('context', 368)),
        initial_empty])
    t.line('  branch ' + good + ' loop(context,' + rounded + ',' + t.c(0) + ') no()')
    t.line('block loop(cx:readbuf,pages:u64,i:u64)')
    more = t.op('bool', 'compare.lt', 'i', t.c(64))
    t.line('  branch ' + more + ' slot(cx,pages,i) yes()')
    t.line('block slot(sx:readbuf,spages:u64,si:u64)')
    at = t.op('u64', 'int.add.wrap', t.c(8768), t.op('u64', 'int.mul.wrap', 'si', t.c(8)))
    occupied = t.op('bool', 'compare.ne', t.read('sx', at), t.c(0))
    expected = t.op('bool', 'compare.lt', 'si', 'spages')
    matches = t.op('bool', 'compare.eq', occupied, expected)
    following = t.op('u64', 'int.add.wrap', 'si', t.c(1))
    t.line('  branch ' + matches + ' loop(sx,spages,' + following + ') no()')
    t.line('block yes()')
    t.line('  ret(' + t.c(True, 'bool') + ')')
    t.line('block no()')
    t.line('  ret(' + t.c(False, 'bool') + ')')
    t.line('end')

    t.line('fn ac_state(pool:readbuf,claim:readbuf,context:readbuf) -> (bool) effects(read,trap) entry(start)')
    t.line('block start(pool:readbuf,claim:readbuf,context:readbuf)')
    generation = t.read('context', 272)
    heap_generation = t.read('context', 8752)
    active = t.read('context', 280)
    used, arenas = t.read('context', 288), t.read('context', 296)
    live, heap_live = t.read('context', 304), t.read('context', 368)
    free, capacity = t.read('context', 312), t.read('claim', 56)
    transitions = t.op('u64', 'int.sub.wrap', generation, t.c(1))
    heap_transitions = t.op('u64', 'int.sub.wrap', heap_generation, t.c(1))
    combined = t.op('u64', 'int.add.wrap', live, heap_live)
    global_epoch = t.op('u64', 'int.add.wrap', generation, heap_transitions)
    checks = [t.eq(t.read('context', 256), STATE_MAGIC),t.eq(t.read('context', 264), 2),
        t.op('bool', 'compare.ge', generation, t.c(1)),
        t.op('bool', 'compare.ge', heap_generation, t.c(1)),
        t.op('bool', 'compare.eq', generation, t.read('context', 8208)),
        t.op('bool', 'compare.eq', used, t.read('pool', 32)),
        t.op('bool', 'compare.eq', used, t.read('claim', 32)),
        t.op('bool', 'compare.eq', arenas, t.read('pool', 40)),
        t.op('bool', 'compare.eq', arenas, t.read('claim', 40)),
        t.op('bool', 'compare.le', live, t.c(64)),
        t.op('bool', 'compare.le', heap_live, t.c(64)),
        t.op('bool', 'compare.le', combined, capacity),
        t.op('bool', 'compare.eq', free, t.op('u64', 'int.sub.wrap', capacity, combined)),
        t.op('bool', 'compare.eq', transitions, t.read('context', 352)),
        t.op('bool', 'compare.eq', active, t.op('u64', 'bit.and', transitions, t.c(1))),
        t.op('bool', 'compare.le', generation, t.op('u64', 'int.sub.wrap', t.c(MASK), heap_transitions)),
        t.op('bool', 'compare.eq', global_epoch, t.read('context', 360)),
        t.eq(t.read('context', 376), 0),
        t.op('bool', 'compare.eq', live, t.call('u64', 'uc_live_count', 'context', t.c(8224))),
        t.call('bool', 'uc_heap', 'context')]
    t.line('  branch ' + t.all(checks) + ' history(context) no()')
    # Preserve the original anonymous last-transaction rules, including
    # committed partial mprotect ENOMEM. Heap-only changes leave them intact.
    original_state = functions(ORIGINALS['coordinator'].read_bytes())['ac_state']
    history = original_state[original_state.index(b'block history(hx:readbuf)'):]
    t.lines.extend(history.decode().splitlines())


def adapted_config():
    original = functions(ORIGINALS['coordinator'].read_bytes())['ac_config']
    changed = original
    sites = {37:(int.from_bytes(b'HKVMC001','little'),CONFIG_MAGIC),42:(1,2),
        121:(0,752),126:(0,8736),131:(0,16928),136:(0,2048),141:(0,24576),
        146:(0,HEAP_BASE),151:(0,HEAP_END),156:(0,5184)}
    for variable,(before,after) in sites.items():
        prefix = ('  ac_config__v' + str(variable) + ':u64 = const() ').encode()
        old = prefix + ('{"value":' + str(before) + '}\n').encode()
        new = prefix + ('{"value":' + str(after) + '}\n').encode()
        assert changed.count(old) == 1
        changed = changed.replace(old,new,1)
    restored = changed
    for variable,(before,after) in sites.items():
        prefix = ('  ac_config__v' + str(variable) + ':u64 = const() ').encode()
        new = prefix + ('{"value":' + str(after) + '}\n').encode()
        old = prefix + ('{"value":' + str(before) + '}\n').encode()
        assert restored.count(new) == 1
        restored = restored.replace(new,old,1)
    assert restored == original
    return changed,dict(original_function_sha256=sha(original),adapted_function_sha256=sha(changed),
        literal_sites={str(k):list(v) for k,v in sites.items()},all_other_function_bytes_unchanged=True,
        complete_reverse_binding=True)


def compose():
    retained, lineage = [], {}
    for label, path in ORIGINALS.items():
        original = path.read_bytes()
        predecessor = resource_layout.restore_source(str(path.relative_to(ROOT)), original)
        assert sha(predecessor) == ORIGINAL_SHA256[label], ('published predecessor source changed', label)
        bodies = functions(original)
        names = RETAINED[label]
        retained.extend(bodies[name] for name in names)
        lineage[label] = dict(source=str(path.relative_to(ROOT)), source_sha256=sha(original),
            functions={name: dict(bytes=len(bodies[name]), sha256=sha(bodies[name])) for name in names},
            whole_function_bodies_byte_identical=True, renames={},
            published_predecessor_sha256=sha(predecessor),
            resource_layout_adaptation=dict(profile=resource_layout.ARENA_PROFILE,
                source=str(path.relative_to(ROOT)),source_sha256=sha(original),
                predecessor_sha256=sha(predecessor),
                declared_literal_sites=resource_layout.adaptation_binding(str(path.relative_to(ROOT)))['declared_literal_sites'],
                complete_source_reverse_binding=True,all_other_source_bytes_unchanged=True))
    brk = BRK_SOURCE.read_bytes()
    assert sha(brk) == '009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29'
    brk_functions = functions(brk)
    retained.extend(brk_functions[name] for name in BRK_RETAINED)
    lineage['brk'] = dict(source=str(BRK_SOURCE.relative_to(ROOT)),source_sha256=sha(brk),
        functions={name:dict(bytes=len(brk_functions[name]),sha256=sha(brk_functions[name]))
                   for name in BRK_RETAINED},whole_function_bodies_byte_identical=True,renames={})
    config, config_lineage = adapted_config()
    retained.append(config)
    assert sha(ORIGINAL_PLAN.read_bytes()) == '0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe'
    text = Text()
    entry(text)
    owner_admission(text)
    page_resolution(text)
    publication(text)
    shared_state(text)
    authored = text.text()
    header = ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(' + EXPORT + ')\n'
              'import ' + IMPORT + '(readbuf,readbuf,readbuf) -> (u64) effects(read,trap)\n').encode()
    source = header + authored + b''.join(retained)
    assert len(functions(source)) == len(functions(authored)) + len(retained) == 22
    contract = dict(
        schema='heptakernel.disk-init-shared-usercopy-plan-abi.v2', source=str(SOURCE.relative_to(ROOT)),
        source_sha256=sha(source), profile='hepta.hia.program.disjoint.v1', export=EXPORT,
        arguments=['request:readbuf', 'owners:readbuf', 'plan:mutbuf'], result='u64',
        effects=['read', 'write', 'trap'], effect_mask=14, root_bytes=[64, 65600, 192],
        scalar_register_words=6,
        import_provider=dict(name=IMPORT, arguments=['readbuf', 'readbuf', 'readbuf'],
                             result='u64', effects=['read', 'trap'], effect_mask=10, call_sites=1),
        request=dict(bytes=64, words=8, magic_ascii='HKUCQ001', magic=REQUEST_MAGIC, version=1,
            fields=['magic', 'version', 'direction', 'user_address', 'admitted_count',
                    'reserved0', 'reserved1', 'reserved2'], directions={'from_user': 0, 'to_user': 1},
            count_minimum=0, count_maximum=4096, reserved_zero=True, vfs_preflight_already_admitted_count=True),
        owners=dict(bytes=65600, regions=dict(vm=[0,40960], pool=[40960,12288],
            paging_header=[53248,64], claim=[53312,12288]),
            official_metadata=[4096,4096], official_book=[8192,544],heap_book=[8736,544],
            combined_owner=[4096,5184],brk_state=[752,64],
            publication=[256,128], table_a=[32768,4096], table_b=[36864,4096],
            borrowed_ownership_roots=[[40960,12288],[53312,12288],[4096,5184]],
            pool_declared_root_equals_context_plus=40960,
            claim_declared_root_equals_context_plus=53312,
            whole_prefix_inside_image=True, whole_prefix_disjoint_from_paging_slab_and_copy_pair=True,
            paging_header_binds_config_kernel_bounds_and_pml4=True,
            readonly_input_bytes_preserved=True, inactive_table_and_private_scratch_uninterpreted=True),
        plan=dict(bytes=192, header_bytes=64, segment_bytes=64, maximum_segments=2,
            magic_ascii='HKUCP002', magic=PLAN_MAGIC, version=2, magic_written_last=True,
            header_fields=['magic','version','direction','user_address','admitted_count',
                           'permitted_prefix','segment_count','global_mapping_epoch'],
            segment_offsets=[64,128], segment_fields=['virtual_page','physical_page','page_offset',
                'segment_bytes','stage_offset','owner_kind','owner_index','expected_pte'],
            owner_kinds={'initial_claim':0,'anonymous_book':1,'heap_book':2},
            expected_pte_ad_cleared=True, ad_mask=0x60,
            unused_segments_all_zero=True, segment_offsets_and_lengths_are_contiguous=True,
            rejection_preserves_complete_output=True, success_overwrites_complete_output=True),
        initial_pages=[dict(virtual_address=va,claim_index=index,pte_flags=flags)
            for va,index,flags in [(0x40000000,1,5),(0x40002000,0,NX|7),
                (0x40004000,2,NX|7),(0x40005000,3,NX|7),(0x40006000,4,NX|7),(0x40007000,5,NX|7)]],
        initial_envelope=[0x40000000,0x40008000], initial_holes=[0x40001000,0x40003000],
        anonymous_window=[0x40200000,0x40240000], anonymous_pages=64, page_bytes=4096,
        heap_window=[HEAP_BASE,HEAP_END],heap_pages=64,
        heap=dict(owner_kind=2,book=[8736,544],state=[752,64],pte_flags=NX|7,
            expected_pte_derived_from_book=True,actual_pt0_observed=False,
            exact_occupied_prefix='ceil((current_break - 0x40008000) / 4096)',
            zero_tail_required=True,minimum_break=HEAP_BASE,arena=[HEAP_BASE,HEAP_END],
            byte_state_epoch_nonzero=True,book_generation_not_above_byte_state_epoch=True,
            generation_one_requires_empty_heap=True,
            bytes_beyond_current_break_in_final_owned_page_remain_page_accessible=True),
        configuration_v2=dict(magic_ascii='HKVMC002',version=2,
            fixed_replacement_words={str(k):v for k,v in V2_CONFIG_WORDS.items()},
            all_other_geometry_unchanged=True,adaptation=config_lineage),
        publication_v2=dict(magic_ascii='HKVMR002',version=2,
            anonymous_generation_offset=272,active_index_offset=280,
            anonymous_live_pages_offset=304,total_physical_free_pages_offset=312,
            anonymous_transitions_offset=352,global_mapping_epoch_offset=360,
            heap_live_pages_offset=368,reserved_zero_offset=376,
            exact_total_free='initial_claim_free_pages - anonymous_live_pages - heap_live_pages'),
        epoch=dict(expression='anonymous_generation + (heap_generation - 1)',
            overflow_guard='anonymous_generation <= UINT64_MAX - (heap_generation - 1)',
            nonzero_book_generations=True,readonly_exhaustion_admitted=True,
            readable_boundary_pairs=[[MASK,1],[1,MASK]],
            anonymous_parity='(anonymous_generation - 1) & 1',
            byte_only_brk_change_leaves_mapping_epoch_unchanged=True,
            heap_mapping_change_invalidates_prior_plan_identity=True,
            consumer_epoch_check_qualified=False),
        anonymous_permissions=dict(owned_pfn_user_nx_exact=True, present_write_pairs=[0,1,3],
            unowned_and_upper_448_entries_exact_zero=True, preserved_ad_history_allowed=True,
            from_user_requires_present=True,to_user_requires_present_and_writable=True),
        statuses=dict(success=0, invalid_shape_or_request=-22, invalid_positive_address=-14,
                      owner_config_claim_state_or_table_mismatch=-5),
        admission_order=['exact root extents', 'request magic/version/direction/count/reserved',
            'full ordinary owner/config/paging/state/active-table validation',
            'count zero publishes empty plan without any user-address check',
            'positive count numeric range and admitted start window',
            'maximal permitted prefix, then complete plan publication'],
        zero_count_ignores_user_address=True, positive_numeric_limit=0x7ffffffff000,
        positive_start_outside_admitted_windows_is_efault=True,
        positive_start_at_hole_or_denied_page_publishes_zero_prefix=True,
        later_hole_denial_or_window_end_publishes_maximal_prefix=True,
        errors_are_full_width_twos_complement_u64=True,
        closed_graph=dict(objects=2, abi_records=3, rel32_calls=1, native_gate_capacity=24,
                          imports_resolved_inside_graph=True, ordinary_contract=1),
        authoring=dict(published_base_commit=PUBLISHED_COMMIT, retained=lineage,
            planner_predecessor=dict(source=str(ORIGINAL_PLAN.relative_to(ROOT)),
                sha256=sha(ORIGINAL_PLAN.read_bytes()),abi=str(ORIGINAL_PLAN_ABI.relative_to(ROOT)),
                abi_sha256=sha(ORIGINAL_PLAN_ABI.read_bytes()),
                author=str(ORIGINAL_PLAN_AUTHOR.relative_to(ROOT)),
                author_sha256=sha(ORIGINAL_PLAN_AUTHOR.read_bytes())),
            adapted_config=config_lineage,
            authored_functions={name:dict(bytes=len(body),sha256=sha(body))
                                for name,body in functions(authored).items()},
            authored_body_sha256=sha(authored), source_sha256=sha(source), emits_machine_code=False),
        scope=dict(ordinary_byte_views_only=True, physical_memory_access=False,
            user_bytes_copied=False, cpu_state_or_actual_page_tables_read=False,
            pmm_or_page_table_mutation=False, default_runtime_integrated=False,
            standalone_build_qualifies_runtime=False, smp=False,
            exact_root_storage_and_nonaliasing_are_caller_preconditions=True,
            numeric_declared_roots_do_not_prove_actual_host_pointer_identity=True,
            six_retained_frames_plus_both_books_authenticate_one_pmm=True,
            physical_capacity_increased=False,logical_slots=128,
            heap_pt0_observation_or_consumer_qualification=False,
            stale_plan_rejection_by_privileged_consumer_qualified=False,
            caller_owns_exclusive_stable_snapshot=True,
            future_transport_must_revalidate_actual_geometry_permissions_and_generation=True),
        full_linux_acceptance='HOLD', runtime_qualified=False)
    return source, contract


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    source, contract = compose()
    abi = (json.dumps(contract, indent=2, sort_keys=True) + '\n').encode()
    if args.check:
        assert SOURCE.read_bytes() == source
        assert ABI.read_bytes() == abi
    else:
        for path, data in [(SOURCE,source),(ABI,abi)]:
            temporary = path.with_suffix(path.suffix + '.new')
            temporary.write_bytes(data)
            temporary.replace(path)
    print(json.dumps(dict(status='PASS', source_sha256=sha(source), source_bytes=len(source),
                         abi_sha256=sha(abi), functions=len(functions(source)))))


if __name__ == '__main__':
    main()
