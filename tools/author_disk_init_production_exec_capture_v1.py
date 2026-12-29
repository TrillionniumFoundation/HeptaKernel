#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an owned argv/envp capture for the default disk-init address space."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from author_disk_init_vm_frame import Text as BaseText
from author_disk_init_usercopy_frame import unique_block_parameters

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_production_exec_capture_v1.hepta'
ABI = ROOT / 'compatibility/disk-init-production-exec-capture-v1-abi.json'
EXPORT = 'native_disk_init_production_exec_capture_v1'
PROFILE = 'hepta.hia.program.userviews.v1'
RAW_BYTES, OWNER_BYTES, OUTPUT_BYTES = 160, 65600, 8768
RAW_AT, WINDOW_AT, WINDOW_BYTES = 128, 320, 4096
REQUEST_AT, PLAN_AT, STAGE_AT = 4416, 4480, 4672
REQUEST_BYTES, PLAN_BYTES, STAGE_BYTES = 64, 192, 4096
LEGACY_BASE = 0x600000
MAGIC = int.from_bytes(b'HKXAC001', 'little')
REQUEST_MAGIC = int.from_bytes(b'HKUCQ001', 'little')
PLAN_MAGIC = int.from_bytes(b'HKUCP001', 'little')
U64 = (1 << 64) - 1
IMPORTS = {
    'native_disk_init_usercopy_plan': ('readbuf,readbuf,mutbuf', 'u64', 'read,write,trap'),
    'native_disk_init_usercopy': ('readbuf,readbuf,mutbuf', 'u64', 'privilege,read,write,trap'),
}
sha = lambda raw: hashlib.sha256(raw).hexdigest()

class Text(BaseText):
    def read(self, root, at, mutable=True):
        return self.call('u64', 'cap_word' if mutable else 'cap_read', root, self.c(at, 'u64'))
    def write(self, root, at, value):
        return self.call('u32', 'cap_put', root, self.c(at, 'u64'), value)
    def end(self, *loans):
        for loan in reversed(loans):
            self.endloan(loan)
    def all(self, checks):
        result = checks[0]
        for check in checks[1:]:
            result = self.op('bool', 'bool.and', result, check)
        return result
    def signed_error(self, result):
        return self.op('bool', 'compare.ge', result, self.c(1 << 63, 'u64'))
    def returned(self, value):
        self.line('  ret(' + value + ')')

def finish_errors(t, names):
    for name, number in names:
        t.line('block ' + name + '()')
        t.returned(t.c((-number) & U64, 'u64'))
    t.line('end')

def entry_body():
    t = Text()
    t.line('fn ' + EXPORT + '(raw:readbuf,owners:readbuf,work:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(raw:readbuf,owners:readbuf,work:mutbuf)')
    good = t.all([t.op('bool', 'compare.eq', t.op('usize', 'buffer.len', name), t.c(size))
                  for name, size in (('raw', RAW_BYTES), ('owners', OWNER_BYTES), ('work', OUTPUT_BYTES))])
    t.line('  branch ' + good + ' number(raw,owners,work) invalid()')
    t.line('block number(raw:readbuf,owners:readbuf,work:mutbuf)')
    number = t.op('u64', 'bit.and', t.read('raw', 112, False), t.c(0xffffffff, 'u64'))
    good = t.op('bool', 'compare.eq', number, t.c(59, 'u64'))
    t.line('  branch ' + good + ' initialize(raw,owners,work) invalid()')
    t.line('block initialize(raw:readbuf,owners:readbuf,work:mutbuf)')
    zero, size, octet = t.c(0), t.c(OUTPUT_BYTES), t.c(0, 'u8')
    t.line('  _ = buffer.fill_range(work,' + zero + ',' + size + ',' + octet + ')')
    t.call('u32', 'cap_snapshot', 'raw', 'work')
    t.write('work', 80, t.c(WINDOW_BYTES, 'u64'))
    t.write('work', 112, t.read('owners', 272, False))
    z = t.c(0, 'u64')
    result = t.call('u64', 'cap_copy', 'owners', 'work', z, z)
    okay = t.op('bool', 'compare.eq', result, z)
    t.line('  branch ' + okay + ' arguments(owners,work) failed(' + result + ')')
    t.line('block arguments(owners:readbuf,work:mutbuf)')
    result = t.call('u64', 'cap_vector', 'owners', 'work', t.c(0, 'u64'))
    okay = t.op('bool', 'compare.eq', result, t.c(0, 'u64'))
    t.line('  branch ' + okay + ' environment(owners,work) failed(' + result + ')')
    t.line('block environment(owners:readbuf,work:mutbuf)')
    result = t.call('u64', 'cap_vector', 'owners', 'work', t.c(1, 'u64'))
    okay = t.op('bool', 'compare.eq', result, t.c(0, 'u64'))
    t.line('  branch ' + okay + ' publish(work) failed(' + result + ')')
    t.line('block publish(work:mutbuf)')
    for at, value in ((8, 1), (16, RAW_BYTES), (24, OUTPUT_BYTES), (88, 59), (96, WINDOW_AT), (120, 3)):
        t.write('work', at, t.c(value, 'u64'))
    t.write('work', 0, t.c(MAGIC, 'u64'))
    t.returned(t.c(0, 'u64'))
    t.line('block failed(result:u64)')
    t.returned('result')
    finish_errors(t, [('invalid', 22)])
    return t.text()

def copy_body():
    t = Text()
    t.line('fn cap_copy(owners:readbuf,work:mutbuf,address:u64,count:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(owners:readbuf,work:mutbuf,address:u64,count:u64)')
    for index, value in enumerate((REQUEST_MAGIC, 1, 0, 'address', 'count', 0, 0, 0)):
        t.write('work', REQUEST_AT + index * 8, value if isinstance(value, str) else t.c(value, 'u64'))
    request = t.borrow('readbuf', 'work', REQUEST_AT, REQUEST_BYTES)
    plan = t.borrow('mutbuf', 'work', PLAN_AT, PLAN_BYTES)
    result = t.call('u64', 'native_disk_init_usercopy_plan', request, 'owners', plan)
    t.end(request, plan)
    okay = t.op('bool', 'compare.eq', result, t.c(0, 'u64'))
    t.line('  branch ' + okay + ' planned(owners,work,address,count) plan_failed(' + result + ')')
    t.line('block planned(owners:readbuf,work:mutbuf,address:u64,count:u64)')
    prefix = t.read('work', PLAN_AT + 40)
    checks = []
    for at, value in ((0, PLAN_MAGIC), (8, 1), (16, 0), (24, 'address'), (32, 'count')):
        wanted = value if isinstance(value, str) else t.c(value, 'u64')
        checks.append(t.op('bool', 'compare.eq', t.read('work', PLAN_AT + at), wanted))
    checks.append(t.op('bool', 'compare.le', prefix, 'count'))
    checks.append(t.op('bool', 'compare.le', t.read('work', PLAN_AT + 48), t.c(2, 'u64')))
    checks.append(t.op('bool', 'compare.eq', t.read('work', PLAN_AT + 56), t.read('work', 112)))
    checks.append(t.op('bool', 'compare.eq', t.read('owners', 272, False), t.read('work', 112)))
    okay = t.all(checks)
    t.line('  branch ' + okay + ' transfer(owners,work,' + prefix + ') broken()')
    t.line('block transfer(owners:readbuf,work:mutbuf,prefix:u64)')
    attempts = t.op('u64', 'int.add.wrap', t.read('work', 104), t.c(1, 'u64'))
    t.write('work', 104, attempts)
    plan = t.borrow('readbuf', 'work', PLAN_AT, PLAN_BYTES)
    stage = t.borrow('mutbuf', 'work', STAGE_AT, STAGE_BYTES)
    copied = t.call('u64', 'native_disk_init_usercopy', plan, 'owners', stage)
    t.end(plan, stage)
    bad = t.signed_error(copied)
    t.line('  branch ' + bad + ' failed(' + copied + ') copied(owners,work,prefix,' + copied + ')')
    t.line('block copied(owners:readbuf,work:mutbuf,prefix:u64,copied:u64)')
    okay = t.all([t.op('bool', 'compare.eq', 'prefix', 'copied'),
                  t.op('bool', 'compare.eq', t.read('owners', 272, False), t.read('work', 112))])
    t.line('  branch ' + okay + ' done(copied) broken()')
    t.line('block done(result:u64)')
    t.returned('result')
    t.line('block plan_failed(result:u64)')
    negative = t.signed_error('result')
    t.line('  branch ' + negative + ' failed(result) broken()')
    t.line('block failed(result:u64)')
    t.returned('result')
    finish_errors(t, [('broken', 5)])
    return t.text()

def vector_body():
    t = Text()
    t.line('fn cap_vector(owners:readbuf,work:mutbuf,which:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(owners:readbuf,work:mutbuf,which:u64)')
    eight = t.c(8, 'u64')
    delta = t.op('u64', 'int.mul.wrap', 'which', eight)
    source_at = t.op('u64', 'int.add.wrap', t.c(RAW_AT + 80, 'u64'), delta)
    pointer = t.call('u64', 'cap_word', 'work', source_at)
    null = t.op('bool', 'compare.eq', pointer, t.c(0, 'u64'))
    t.line('  branch ' + null + ' done() begin(owners,work,which,' + pointer + ')')
    t.line('block begin(owners:readbuf,work:mutbuf,which:u64,pointer:u64)')
    front = t.read('work', 72)
    pointer_at = t.op('u64', 'int.add.wrap', t.c(32, 'u64'), t.op('u64', 'int.mul.wrap', 'which', t.c(8, 'u64')))
    captured = t.op('u64', 'int.add.wrap', t.c(LEGACY_BASE, 'u64'), front)
    t.call('u32', 'cap_put', 'work', pointer_at, captured)
    t.line('  jump loop(owners,work,which,pointer)')
    t.line('block loop(owners:readbuf,work:mutbuf,which:u64,pointer:u64)')
    result = t.call('u64', 'cap_copy', 'owners', 'work', 'pointer', t.c(8, 'u64'))
    bad = t.signed_error(result)
    t.line('  branch ' + bad + ' failed(' + result + ') word(owners,work,which,pointer,' + result + ')')
    t.line('block word(owners:readbuf,work:mutbuf,which:u64,pointer:u64,copied:u64)')
    complete = t.op('bool', 'compare.eq', 'copied', t.c(8, 'u64'))
    t.line('  branch ' + complete + ' value(owners,work,which,pointer) fault()')
    t.line('block value(owners:readbuf,work:mutbuf,which:u64,pointer:u64)')
    address = t.read('work', STAGE_AT)
    front, tail = t.read('work', 72), t.read('work', 80)
    end = t.op('u64', 'int.add.wrap', front, t.c(8, 'u64'))
    fits = t.op('bool', 'compare.le', end, tail)
    t.line('  branch ' + fits + ' classify(owners,work,which,pointer,' + address + ') large()')
    t.line('block classify(owners:readbuf,work:mutbuf,which:u64,pointer:u64,address:u64)')
    null = t.op('bool', 'compare.eq', 'address', t.c(0, 'u64'))
    t.line('  branch ' + null + ' terminate(work) capacity(owners,work,which,pointer,address)')
    t.line('block terminate(work:mutbuf)')
    front = t.read('work', 72)
    destination = t.op('u64', 'int.add.wrap', t.c(WINDOW_AT, 'u64'), front)
    t.call('u32', 'cap_put', 'work', destination, t.c(0, 'u64'))
    t.write('work', 72, t.op('u64', 'int.add.wrap', front, t.c(8, 'u64')))
    t.returned(t.c(0, 'u64'))
    t.line('block capacity(owners:readbuf,work:mutbuf,which:u64,pointer:u64,address:u64)')
    front, tail = t.read('work', 72), t.read('work', 80)
    reserve = t.op('u64', 'int.add.wrap', front, t.c(16, 'u64'))
    fits = t.op('bool', 'compare.lt', reserve, tail)
    capacity = t.op('u64', 'int.sub.wrap', tail, reserve)
    t.line('  branch ' + fits + ' string(owners,work,which,pointer,address,' + capacity + ') large()')
    t.line('block string(owners:readbuf,work:mutbuf,which:u64,pointer:u64,address:u64,capacity:u64)')
    result = t.call('u64', 'cap_copy', 'owners', 'work', 'address', 'capacity')
    bad = t.signed_error(result)
    t.line('  branch ' + bad + ' failed(' + result + ') scanned(owners,work,which,pointer,capacity,' + result + ')')
    t.line('block scanned(owners:readbuf,work:mutbuf,which:u64,pointer:u64,capacity:u64,copied:u64)')
    size = t.call('u64', 'cap_string_size', 'work', 'copied')
    found = t.op('bool', 'compare.ne', size, t.c(0, 'u64'))
    t.line('  branch ' + found + ' save(owners,work,which,pointer,' + size + ') unterminated(capacity,copied)')
    t.line('block unterminated(capacity:u64,copied:u64)')
    short = t.op('bool', 'compare.lt', 'copied', 'capacity')
    t.line('  branch ' + short + ' fault() large()')
    t.line('block save(owners:readbuf,work:mutbuf,which:u64,pointer:u64,size:u64)')
    front, tail = t.read('work', 72), t.read('work', 80)
    begin = t.op('u64', 'int.sub.wrap', tail, 'size')
    t.call('u32', 'cap_save_string', 'work', begin, 'size')
    slot = t.op('u64', 'int.add.wrap', t.c(WINDOW_AT, 'u64'), front)
    address = t.op('u64', 'int.add.wrap', t.c(LEGACY_BASE, 'u64'), begin)
    t.call('u32', 'cap_put', 'work', slot, address)
    t.write('work', 72, t.op('u64', 'int.add.wrap', front, t.c(8, 'u64')))
    t.write('work', 80, begin)
    t.write('work', 64, t.op('u64', 'int.add.wrap', t.read('work', 64), 'size'))
    count_at = t.op('u64', 'int.add.wrap', t.c(48, 'u64'), t.op('u64', 'int.mul.wrap', 'which', t.c(8, 'u64')))
    count = t.op('u64', 'int.add.wrap', t.call('u64', 'cap_word', 'work', count_at), t.c(1, 'u64'))
    t.call('u32', 'cap_put', 'work', count_at, count)
    next_pointer = t.op('u64', 'int.add.wrap', 'pointer', t.c(8, 'u64'))
    forward = t.op('bool', 'compare.gt', next_pointer, 'pointer')
    t.line('  branch ' + forward + ' loop(owners,work,which,' + next_pointer + ') fault()')
    t.line('block done()')
    t.returned(t.c(0, 'u64'))
    t.line('block failed(result:u64)')
    t.returned('result')
    finish_errors(t, [('fault', 14), ('large', 7)])
    return t.text()

def byte_helpers():
    t = Text()
    t.line('fn cap_read(q:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(q:readbuf,at:u64)')
    zero = t.c(0, 'u64')
    t.line('  jump loop(q,at,' + zero + ',' + zero + ')')
    t.line('block loop(q:readbuf,at:u64,index:u64,word:u64)')
    more = t.op('bool', 'compare.lt', 'index', t.c(8, 'u64'))
    t.line('  branch ' + more + ' byte(q,at,index,word) done(word)')
    t.line('block byte(q:readbuf,at:u64,index:u64,word:u64)')
    off = t.op('u64', 'int.add.wrap', 'at', 'index')
    ix = t.value('usize', 'int.cast(' + off + ') {"mode":"wrap"}')
    byte = t.op('u8', 'buffer.load', 'q', ix)
    full = t.value('u64', 'int.cast(' + byte + ') {"mode":"wrap"}')
    shift = t.op('u64', 'int.mul.wrap', 'index', t.c(8, 'u64'))
    part = t.op('u64', 'int.shl.checked', full, shift)
    value = t.op('u64', 'bit.or', 'word', part)
    nxt = t.op('u64', 'int.add.wrap', 'index', t.c(1, 'u64'))
    t.line('  jump loop(q,at,' + nxt + ',' + value + ')')
    t.line('block done(word:u64)')
    t.returned('word')
    t.line('end')
    t.line('fn cap_word(q:mutbuf,at:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(q:mutbuf,at:u64)')
    view = t.op('readbuf', 'borrow.read', 'q')
    word = t.call('u64', 'cap_read', view, 'at')
    t.end(view)
    t.returned(word)
    t.line('end')
    t.line('fn cap_put(q:mutbuf,at:u64,word:u64) -> (u32) effects(write,trap) entry(start)')
    t.line('block start(q:mutbuf,at:u64,word:u64)')
    t.line('  jump loop(q,at,word,' + t.c(0, 'u64') + ')')
    t.line('block loop(q:mutbuf,at:u64,word:u64,index:u64)')
    more = t.op('bool', 'compare.lt', 'index', t.c(8, 'u64'))
    t.line('  branch ' + more + ' byte(q,at,word,index) done()')
    t.line('block byte(q:mutbuf,at:u64,word:u64,index:u64)')
    off = t.op('u64', 'int.add.wrap', 'at', 'index')
    ix = t.value('usize', 'int.cast(' + off + ') {"mode":"wrap"}')
    shift = t.op('u64', 'int.mul.wrap', 'index', t.c(8, 'u64'))
    value = t.op('u64', 'int.shr.checked', 'word', shift)
    byte = t.value('u8', 'int.cast(' + value + ') {"mode":"wrap"}')
    t.line('  _ = buffer.store(q,' + ix + ',' + byte + ')')
    nxt = t.op('u64', 'int.add.wrap', 'index', t.c(1, 'u64'))
    t.line('  jump loop(q,at,word,' + nxt + ')')
    t.line('block done()')
    t.returned(t.c(0, 'u32'))
    t.line('end')
    t.line('fn cap_snapshot(raw:readbuf,work:mutbuf) -> (u32) effects(read,write,trap) entry(start)')
    t.line('block start(raw:readbuf,work:mutbuf)')
    t.line('  jump loop(raw,work,' + t.c(0) + ')')
    t.line('block loop(raw:readbuf,work:mutbuf,index:usize)')
    more = t.op('bool', 'compare.lt', 'index', t.c(RAW_BYTES))
    t.line('  branch ' + more + ' byte(raw,work,index) done()')
    t.line('block byte(raw:readbuf,work:mutbuf,index:usize)')
    byte = t.op('u8', 'buffer.load', 'raw', 'index')
    target = t.op('usize', 'int.add.wrap', 'index', t.c(RAW_AT))
    t.line('  _ = buffer.store(work,' + target + ',' + byte + ')')
    nxt = t.op('usize', 'int.add.wrap', 'index', t.c(1))
    t.line('  jump loop(raw,work,' + nxt + ')')
    t.line('block done()')
    t.returned(t.c(0, 'u32'))
    t.line('end')
    t.line('fn cap_string_size(work:mutbuf,count:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(work:mutbuf,count:u64)')
    t.line('  jump loop(work,count,' + t.c(0, 'u64') + ')')
    t.line('block loop(work:mutbuf,count:u64,index:u64)')
    more = t.op('bool', 'compare.lt', 'index', 'count')
    t.line('  branch ' + more + ' byte(work,count,index) missing()')
    t.line('block byte(work:mutbuf,count:u64,index:u64)')
    at = t.op('u64', 'int.add.wrap', t.c(STAGE_AT, 'u64'), 'index')
    ix = t.value('usize', 'int.cast(' + at + ') {"mode":"wrap"}')
    byte = t.op('u8', 'buffer.load', 'work', ix)
    null = t.op('bool', 'compare.eq', byte, t.c(0, 'u8'))
    nxt = t.op('u64', 'int.add.wrap', 'index', t.c(1, 'u64'))
    t.line('  branch ' + null + ' done(' + nxt + ') loop(work,count,' + nxt + ')')
    t.line('block done(size:u64)')
    t.returned('size')
    t.line('block missing()')
    t.returned(t.c(0, 'u64'))
    t.line('end')
    t.line('fn cap_save_string(work:mutbuf,begin:u64,count:u64) -> (u32) effects(read,write,trap) entry(start)')
    t.line('block start(work:mutbuf,begin:u64,count:u64)')
    t.line('  jump loop(work,begin,count,' + t.c(0, 'u64') + ')')
    t.line('block loop(work:mutbuf,begin:u64,count:u64,index:u64)')
    more = t.op('bool', 'compare.lt', 'index', 'count')
    t.line('  branch ' + more + ' byte(work,begin,count,index) done()')
    t.line('block byte(work:mutbuf,begin:u64,count:u64,index:u64)')
    source = t.op('u64', 'int.add.wrap', t.c(STAGE_AT, 'u64'), 'index')
    target = t.op('u64', 'int.add.wrap', t.c(WINDOW_AT, 'u64'), t.op('u64', 'int.add.wrap', 'begin', 'index'))
    si = t.value('usize', 'int.cast(' + source + ') {"mode":"wrap"}')
    ti = t.value('usize', 'int.cast(' + target + ') {"mode":"wrap"}')
    byte = t.op('u8', 'buffer.load', 'work', si)
    t.line('  _ = buffer.store(work,' + ti + ',' + byte + ')')
    nxt = t.op('u64', 'int.add.wrap', 'index', t.c(1, 'u64'))
    t.line('  jump loop(work,begin,count,' + nxt + ')')
    t.line('block done()')
    t.returned(t.c(0, 'u32'))
    t.line('end')
    return t.text()

def compose():
    header = 'hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n'
    for name, (arguments, result, effects) in IMPORTS.items():
        header += 'import ' + name + '(' + arguments + ') -> (' + result + ') effects(' + effects + ')\n'
    body = entry_body() + copy_body() + vector_body() + byte_helpers()
    source = (header + unique_block_parameters(body)).encode()
    assert source.count(b'"function":"native_disk_init_usercopy_plan"') == 1
    assert source.count(b'"function":"native_disk_init_usercopy"') == 1
    assert b'x86.' not in source and b'borrow.address' not in source
    abi = dict(
        schema='heptakernel.disk-init-production-exec-capture-abi.v1',
        profile=PROFILE, export=EXPORT, source=str(SOURCE.relative_to(ROOT)),
        source_sha256=sha(source), root_bytes=[RAW_BYTES, OWNER_BYTES, OUTPUT_BYTES],
        parameters=['readbuf', 'readbuf', 'mutbuf'], result='u64',
        effects=['privilege', 'read', 'write', 'trap'],
        imports={name:dict(parameters=args.split(','),result=result,effects=effects.split(','),calls=1)
                 for name,(args,result,effects) in IMPORTS.items()},
        regions=dict(header=[0,128],raw_snapshot=[RAW_AT,RAW_BYTES],padding=[288,32],
                     captured_window=[WINDOW_AT,WINDOW_BYTES],copy_request=[REQUEST_AT,REQUEST_BYTES],
                     owned_plan=[PLAN_AT,PLAN_BYTES],copy_stage=[STAGE_AT,STAGE_BYTES]),
        header=dict(magic=0,version=8,raw_bytes=16,output_bytes=24,argv=32,envp=40,
                    argc=48,envc=56,string_bytes=64,table_bytes=72,strings_begin=80,
                    canonical_syscall=88,window_offset=96,transfer_calls=104,generation=112,flags=120),
        magic=MAGIC,version=1,ready_flags=3,
        syscall=dict(raw_offset=112,normalization_mask=0xffffffff,selected=59,
                     internal_canonical_number=59,complete_raw_snapshot=True),
        user_pointers=dict(argv_raw_offset=80,envp_raw_offset=88,full_width_bits=64,
                           pointer_read_bytes=8,byte_direction=0,legacy_input_window_supported=False,
                           actual_owned_read_required=True,rebased_private_window=[LEGACY_BASE,LEGACY_BASE+WINDOW_BYTES]),
        capture=dict(pointer_table_grows_up=True,strings_grow_down=True,
                     source_pointer_values_are_not_truncated=True,source_window_not_relabelled=True,
                     imported_plan_generation_bound=True,positive_planner_status_rejected=True,
                     transfer_must_equal_planned_prefix=True,
                     readonly_owner_generation_rechecked_after_transfer=True,
                     empty_vectors_still_require_owner_and_transfer_admission=True,
                     accepted_short_prefix_must_contain_complete_word_or_string=True,
                     argv_before_envp=True,duplicate_strings_preserved=True,
                     raw_and_owners_unchanged=True,private_scratch_can_change_on_error=True,
                     no_ready_magic_on_error=True,ready_magic_written_last=True),
        statuses=dict(success=0,invalid_root_shape_or_syscall=-22,invalid_or_partial_user_input=-14,
                      capture_capacity_exceeded=-7,malformed_provider_or_changed_generation=-5,
                      other_negative_provider_status='propagated'),
        consumer=dict(source='src/disk_init_production_exec_plan_v1.hepta',
                      request_bytes=13184,argv_destination=9072,envp_destination=9080,
                      window_destination=9088,window_bytes=4096,private_input_only=True),
        scope=dict(pathname_capture=False,exec_image_selection=False,live_commit=False,
                   default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD'))
    return source,abi

def check():
    source, abi = compose()
    encoded=(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()
    assert SOURCE.read_bytes()==source and ABI.read_bytes()==encoded
    return dict(status='PASS',source_sha256=sha(source),source_bytes=len(source),
                root_bytes=abi['root_bytes'],imports=list(IMPORTS),runtime_qualified=False)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    if args.write:
        source,abi=compose()
        assert not SOURCE.exists() and not ABI.exists(),'Never overwrite a frozen source or ABI'
        SOURCE.write_bytes(source)
        ABI.write_text(json.dumps(abi,indent=2,sort_keys=True)+'\n')
    print(json.dumps(check(),sort_keys=True))

if __name__=='__main__':
    main()
