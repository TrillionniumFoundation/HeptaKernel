#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the owned-value CPU-time adjustment core; emits text only."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError('CPU-time source author requires Python without -O or -OO')

TOOLS = Path(__file__).resolve().parent
DEPENDENCY = TOOLS/'author_task_rusage_values.py'
DEPENDENCY_SHA256 = 'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3'
if hashlib.sha256(DEPENDENCY.read_bytes()).hexdigest() != DEPENDENCY_SHA256:
    raise RuntimeError('CPU-time source author dependency identity mismatch')
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function, HELPERS, shape

EXPORT = 'native_task_cputime_adjust_values'


def emit_out(f, output, user, system):
    f.write(output, 0, user)
    f.write(output, 8, system)
    f.ret(f.const(0))


def adjust():
    params = (('start_current','readbuf'),('start_previous','mutbuf'),('start_output','mutbuf'))
    f = Function(EXPORT, params)
    shape(f, params, (40,24,16))
    f.block('valid', (('valid_current','readbuf'),('valid_previous','mutbuf'),('valid_output','mutbuf')))
    version = f.read('valid_current', 0)
    mode = f.read('valid_current', 8)
    previous_version = f.call('ct_read_previous', 'u64', 'valid_previous', f.const(0))
    checks = (f.op('compare.eq','bool',(version,f.const(1))),
              f.op('compare.eq','bool',(previous_version,f.const(1))),
              f.op('compare.le','bool',(mode,f.const(1))))
    f.branch(f.all(checks), 'choose', ('valid_current','valid_previous','valid_output'), 'invalid')
    f.block('choose', (('choose_current','readbuf'),('choose_previous','mutbuf'),('choose_output','mutbuf')))
    mode = f.read('choose_current',8)
    user = f.read('choose_current',16)
    system = f.read('choose_current',24)
    runtime = f.read('choose_current',32)
    old_user = f.call('ct_read_previous','u64','choose_previous',f.const(8))
    old_system = f.call('ct_read_previous','u64','choose_previous',f.const(16))
    native = f.op('compare.eq','bool',(mode,f.const(1)))
    f.branch(native,'precise',(user,system,'choose_output'),'tick',
             (user,system,runtime,old_user,old_system,'choose_previous','choose_output'))
    f.block('precise',(('precise_user','u64'),('precise_system','u64'),('precise_output','mutbuf')))
    emit_out(f,'precise_output','precise_user','precise_system')

    values = (('user','u64'),('system','u64'),('runtime','u64'),('old_user','u64'),
              ('old_system','u64'),('previous','mutbuf'),('output','mutbuf'))
    def names(label):return tuple(label+'_'+name for name,_ in values)
    def block(label):f.block(label,tuple((label+'_'+name,typ)for name,typ in values))
    block('tick')
    old_total = f.op('int.add.wrap','u64',('tick_old_user','tick_old_system'))
    overflow = f.op('compare.lt','bool',(old_total,'tick_old_user'))
    f.branch(overflow,'invalid',(),'fresh',names('tick'))
    block('fresh')
    old_total = f.op('int.add.wrap','u64',('fresh_old_user','fresh_old_system'))
    stale = f.op('compare.le','bool',('fresh_runtime',old_total))
    f.branch(stale,'retained',('fresh_old_user','fresh_old_system','fresh_output'),
             'zero_system',names('fresh'))
    f.block('retained',(('retained_user','u64'),('retained_system','u64'),('retained_output','mutbuf')))
    emit_out(f,'retained_output','retained_user','retained_system')

    block('zero_system')
    zero = f.const(0)
    is_zero = f.op('compare.eq','bool',('zero_system_system',zero))
    clamp_args = (zero,'zero_system_runtime','zero_system_old_user','zero_system_old_system',
                  'zero_system_previous','zero_system_output')
    f.branch(is_zero,'clamp',clamp_args,'zero_user',names('zero_system'))
    block('zero_user')
    is_zero = f.op('compare.eq','bool',('zero_user_user',f.const(0)))
    f.branch(is_zero,'clamp',('zero_user_runtime','zero_user_runtime','zero_user_old_user',
                             'zero_user_old_system','zero_user_previous','zero_user_output'),
             'ratio_check',names('zero_user'))
    block('ratio_check')
    total = f.op('int.add.wrap','u64',('ratio_check_user','ratio_check_system'))
    overflow = f.op('compare.lt','bool',(total,'ratio_check_system'))
    f.branch(overflow,'invalid',(),'ratio',('ratio_check_system','ratio_check_runtime',total,
                 'ratio_check_old_user','ratio_check_old_system','ratio_check_previous','ratio_check_output'))
    f.block('ratio',(('ratio_system','u64'),('ratio_runtime','u64'),('ratio_total','u64'),
                     ('ratio_old_user','u64'),('ratio_old_system','u64'),
                     ('ratio_previous','mutbuf'),('ratio_output','mutbuf')))
    scaled = f.call('ct_scale_fraction','u64','ratio_system','ratio_runtime','ratio_total')
    f.lines.append('  jump clamp('+','.join((scaled,'ratio_runtime','ratio_old_user','ratio_old_system',
                                           'ratio_previous','ratio_output'))+')')
    f.block('clamp',(('clamp_proposed_system','u64'),('clamp_runtime','u64'),('clamp_old_user','u64'),
                     ('clamp_old_system','u64'),('clamp_previous','mutbuf'),('clamp_output','mutbuf')))
    system_backwards = f.op('compare.lt','bool',('clamp_proposed_system','clamp_old_system'))
    system = f.op('select','u64',(system_backwards,'clamp_old_system','clamp_proposed_system'))
    user = f.op('int.sub.wrap','u64',('clamp_runtime',system))
    user_backwards = f.op('compare.lt','bool',(user,'clamp_old_user'))
    final_user = f.op('select','u64',(user_backwards,'clamp_old_user',user))
    adjusted_system = f.op('int.sub.wrap','u64',('clamp_runtime','clamp_old_user'))
    final_system = f.op('select','u64',(user_backwards,adjusted_system,system))
    f.write('clamp_previous',16,final_system)
    f.write('clamp_previous',8,final_user)
    emit_out(f,'clamp_output',final_user,final_system)
    f.invalid()
    return f.finish()


def scale():
    # Only caller establishes 0 < a < d <= UINT64_MAX.
    # Prefix invariant: a*prefix = q*d+r, 0 <= r < d, q <= prefix.
    f = Function('ct_scale_fraction',(('start_a','u64'),('start_b','u64'),('start_d','u64')),
                 effects=('trap',))
    zero = f.const(0)
    f.lines.append('  jump loop('+','.join(('start_a','start_b','start_d',zero,zero,zero))+')')
    params = tuple(('loop_'+name,'u64')for name in ('a','b','d','i','q','r'))
    f.block('loop',params)
    more = f.op('compare.lt','bool',('loop_i',f.const(64)))
    f.branch(more,'step',tuple(name for name,_ in params),'done',('loop_q',))
    f.block('step',tuple(('step_'+name,'u64')for name in ('a','b','d','i','q','r')))
    one = f.const(1);zero = f.const(0)
    shift = f.op('int.sub.wrap','u64',(f.const(63),'step_i'))
    shifted = f.op('int.shr.checked','u64',('step_b',shift))
    bit = f.op('bit.and','u64',(shifted,one))
    bit_set = f.op('compare.eq','bool',(bit,one))
    gap = f.op('int.sub.wrap','u64',('step_d','step_r'))
    doubled_carry = f.op('compare.le','bool',(gap,'step_r'))
    doubled_sub = f.op('int.sub.wrap','u64',('step_r',gap))
    doubled_add = f.op('int.add.wrap','u64',('step_r','step_r'))
    doubled_rem = f.op('select','u64',(doubled_carry,doubled_sub,doubled_add))
    first_carry = f.op('select','u64',(doubled_carry,one,zero))
    add_gap = f.op('int.sub.wrap','u64',('step_d','step_a'))
    added_carry = f.op('compare.le','bool',(add_gap,doubled_rem))
    added_sub = f.op('int.sub.wrap','u64',(doubled_rem,add_gap))
    added_add = f.op('int.add.wrap','u64',(doubled_rem,'step_a'))
    added_rem = f.op('select','u64',(added_carry,added_sub,added_add))
    second_carry = f.op('select','u64',(added_carry,one,zero))
    active_carry = f.op('select','u64',(bit_set,second_carry,zero))
    remainder = f.op('select','u64',(bit_set,added_rem,doubled_rem))
    doubled_q = f.op('int.add.wrap','u64',('step_q','step_q'))
    partial_q = f.op('int.add.wrap','u64',(doubled_q,first_carry))
    quotient = f.op('int.add.wrap','u64',(partial_q,active_carry))
    index = f.op('int.add.wrap','u64',('step_i',one))
    f.lines.append('  jump loop('+','.join(('step_a','step_b','step_d',index,quotient,remainder))+')')
    f.block('done',(('done_q','u64'),));f.ret('done_q')
    return f.finish()


def render():
    reader = HELPERS.split('fn rr_write64(',1)[0]
    mutable_reader = reader.replace('rr_read64','ct_read_previous').replace('readbuf','mutbuf')
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
            +'exports('+EXPORT+')\n'+adjust()+scale()+HELPERS+mutable_reader)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--write-to',type=Path);group.add_argument('--check',type=Path)
    args=parser.parse_args();raw=render().encode('ascii')
    if args.write_to:
        args.write_to.parent.mkdir(parents=True,exist_ok=True)
        with args.write_to.open('xb')as stream:stream.write(raw)
        if args.write_to.read_bytes()!=raw:
            raise RuntimeError('Generated CPU-time source readback mismatch')
    elif args.check.read_bytes()!=raw:
        raise RuntimeError('CPU-time source text does not match author output')
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
                         exports=[EXPORT],HIA_executed=False,native_executed=False),sort_keys=True))

if __name__=='__main__':main()
