#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author ordinary wait4 consumption with bound child-resource collection."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions required')
TOOLS = Path(__file__).resolve().parent
PINS = {'author_task_rusage_values.py': 'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3',
        'author_task_rusage_adjusted_snapshot.py': 'cce7eebd1bf38a4e5f8bf9ddbb217145b62b3385de14c61d156a8fd02f4fce73'}
for name, expected in PINS.items():
    assert hashlib.sha256((TOOLS/name).read_bytes()).hexdigest() == expected
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function, HELPERS, shape
from author_task_rusage_adjusted_snapshot import COPY
EXPORT = 'native_task_wait4_rusage_step'
IMPORTS = ('native_task_wait4_plan', 'native_task_wait_consume', 'native_task_rusage_merge', 'native_task_rusage_snapshot')
READY = int.from_bytes(b'HIAW4R01', 'little')


def borrow(f, root, offset, length, mutable=False):
    return f.op('borrow.mut_range' if mutable else 'borrow.read_range', 'mutbuf' if mutable else 'readbuf',
                (root, f.const(offset, 'usize'), f.const(length, 'usize')))


def end(f, *views):
    for view in views:
        f.lines.append('  _ = loan.end('+view+')')


def copy_range(f, source_root, source, destination_root, destination, size):
    src = borrow(f, source_root, source, size)
    dst = borrow(f, destination_root, destination, size, True)
    f.call('wrs_copy', 'u32', src, dst)
    end(f, dst, src)


def accept(f, status, block, arguments):
    f.branch(f.op('compare.eq', 'bool', (status, f.const(0))), block, arguments, 'refused', (status,))


def composition():
    params = (('start_raw', 'readbuf'), ('start_live', 'mutbuf'), ('start_work', 'mutbuf'))
    f = Function(EXPORT, params)
    shape(f, params, (64, 336, 1224))
    f.block('valid', (('valid_raw','readbuf'), ('valid_live','mutbuf'), ('valid_work','mutbuf')))
    ledger = borrow(f, 'valid_live', 0, 128)
    plan = borrow(f, 'valid_work', 608, 352, True)
    status = f.call(IMPORTS[0], 'u64', 'valid_raw', ledger, plan)
    end(f, plan, ledger)
    accept(f, status, 'stage', ('valid_live','valid_work'))
    f.block('stage', (('stage_live','mutbuf'), ('stage_work','mutbuf')))
    copy_range(f, 'stage_live', 0, 'stage_work', 272, 336)
    plan = borrow(f, 'stage_work', 672, 288)
    disposition = f.read(plan, 40)
    end(f, plan)
    normal = f.op('compare.eq','bool',(disposition,f.const(3)))
    f.branch(normal,'binding',('stage_live','stage_work'),'empty',('stage_live','stage_work'))
    f.block('binding', (('binding_live','mutbuf'), ('binding_work','mutbuf')))
    private = borrow(f,'binding_work',272,336)
    status = f.call('wrs_binding','u64',private)
    end(f,private)
    accept(f,status,'merge',('binding_live','binding_work'))
    f.block('merge', (('merge_live','mutbuf'), ('merge_work','mutbuf')))
    parent = borrow(f,'merge_work',400,88)
    child = borrow(f,'merge_work',520,88)
    merged = borrow(f,'merge_work',992,88,True)
    status = f.call(IMPORTS[2],'u64',parent,child,merged)
    end(f,merged,child,parent)
    accept(f,status,'snapshot',('merge_live','merge_work'))
    f.block('snapshot', (('snapshot_live','mutbuf'), ('snapshot_work','mutbuf')))
    child = borrow(f,'snapshot_work',520,88)
    usage = borrow(f,'snapshot_work',1080,144,True)
    status = f.call(IMPORTS[3],'u64',child,usage)
    end(f,usage,child)
    accept(f,status,'staged_total',('snapshot_live','snapshot_work'))
    f.block('staged_total', (('total_live','mutbuf'), ('total_work','mutbuf')))
    copy_range(f,'total_work',992,'total_work',400,88)
    f.lines.append('  jump consume(total_live,total_work)')
    f.block('empty', (('empty_live','mutbuf'), ('empty_work','mutbuf')))
    usage = borrow(f,'empty_work',1080,144,True)
    f.call('wrs_clear','u32',usage)
    end(f,usage)
    f.lines.append('  jump consume(empty_live,empty_work)')
    f.block('consume', (('consume_live','mutbuf'), ('consume_work','mutbuf')))
    plan = borrow(f,'consume_work',672,288)
    ledger = borrow(f,'consume_work',272,128,True)
    reply = borrow(f,'consume_work',960,32,True)
    status = f.call(IMPORTS[1],'u64',plan,ledger,reply)
    end(f,reply,ledger,plan)
    accept(f,status,'commit',('consume_live','consume_work'))
    f.block('commit', (('commit_live','mutbuf'), ('commit_work','mutbuf')))
    f.call('wrs_publish','u32','commit_live','commit_work')
    f.ret(f.const(0))
    f.block('refused', (('refused_status','u64'),))
    f.ret('refused_status')
    f.invalid()
    return f.finish()


def binding():
    f = Function('wrs_binding', (('start_state','readbuf'),), effects=('read','trap'))
    valid = f.op('compare.eq','bool',(f.read('start_state',216),f.const(1)))
    f.branch(valid,'identity',('start_state',),'invalid')
    f.block('identity', (('identity_state','readbuf'),))
    checks = [f.op('compare.eq','bool',(f.read('identity_state',a),f.read('identity_state',b)))
              for a,b in ((224,48),(232,56),(240,96))]
    f.branch(f.all(checks),'valid',(),'stale')
    f.block('valid');f.ret(f.const(0))
    f.block('stale');f.ret(f.const((1<<64)-11))
    f.invalid()
    return f.finish()


def publication():
    f = Function('wrs_publish', (('start_live','mutbuf'),('start_work','mutbuf')), result='u32')
    private = borrow(f,'start_work',272,952)
    values = {name:f.read(private,at) for name,at in (
        ('disposition',688),('result',696),('status',704),('status_present',712),
        ('return_present',664),('consumed',656),('epoch',16),('event',96),('incarnation',56))}
    end(f,private)
    normal = f.op('compare.eq','bool',(values['disposition'],f.const(3)))
    zero,one = f.const(0),f.const(1)
    selected = lambda key:f.op('select','u64',(normal,values[key],zero))
    present = f.op('select','u64',(normal,one,zero))
    fields = {8:one,16:f.const(272),24:values['disposition'],32:values['return_present'],
              40:values['result'],48:values['status_present'],56:values['status'],
              64:selected('result'),72:values['consumed'],80:values['epoch'],88:selected('event'),
              96:present,104:selected('incarnation'),112:present,120:zero}
    for at,value in fields.items():f.write('start_work',at,value)
    copy_range(f,'start_work',1080,'start_work',128,144)
    copy_range(f,'start_work',272,'start_live',0,336)
    f.write('start_work',0,f.const(READY))
    f.ret(f.const(0,'u32'))
    return f.finish()


CLEAR = '''fn wrs_clear(start_bytes:mutbuf) -> (u32) effects(write,trap) entry(start)
block start(start_bytes:mutbuf)
  start_length:usize = buffer.len(start_bytes)
  start_zero:usize = const() {"value":0}
  jump loop(start_bytes,start_length,start_zero)
block loop(loop_bytes:mutbuf,loop_length:usize,loop_at:usize)
  loop_more:bool = compare.lt(loop_at,loop_length)
  branch loop_more byte(loop_bytes,loop_length,loop_at) done()
block byte(byte_bytes:mutbuf,byte_length:usize,byte_at:usize)
  byte_zero:u8 = const() {"value":0}
  _ = buffer.store(byte_bytes,byte_at,byte_zero)
  byte_one:usize = const() {"value":1}
  byte_next:usize = int.add.wrap(byte_at,byte_one)
  jump loop(byte_bytes,byte_length,byte_next)
block done()
  done_zero:u32 = const() {"value":0}
  ret(done_zero)
end
'''


def render():
    signatures = ('readbuf,readbuf,mutbuf','readbuf,mutbuf,mutbuf',
                  'readbuf,readbuf,mutbuf','readbuf,mutbuf')
    imports = ''.join('import '+name+'('+args+') -> (u64) effects(read,write,trap)\n'
                      for name,args in zip(IMPORTS,signatures,strict=True))
    body = composition()+binding()+publication()+HELPERS+COPY+CLEAR
    body = body.replace('rr_read64','wrs_read64').replace('rr_write64','wrs_write64').replace('rac_copy','wrs_copy')
    return 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT+')\n'+imports+body


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--write-to',type=Path);modes.add_argument('--check',type=Path)
    args = parser.parse_args();raw = render().encode('ascii')
    if args.write_to:
        with args.write_to.open('xb') as stream:stream.write(raw)
    else:assert args.check.read_bytes()==raw
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
                          compiler_executions=0,subject_entries=0),sort_keys=True))
