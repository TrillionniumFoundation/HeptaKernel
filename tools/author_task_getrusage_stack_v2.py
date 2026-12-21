#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author sequential HIA getrusage and user-copy planner stack compositions.

Only source text is generated. Native code, graph admission, machine stack
measurement and ordinary-host observations are performed by separate tools.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Stack-v2 source checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import author_task_getrusage_owned_copyout as owned
import author_task_getrusage_owned_frame as frame
import author_disk_init_usercopy_plan as planner

Function, borrow, end = owned.Function, owned.borrow, owned.end
INVALID, INTERNAL, FAULT = owned.INVALID, owned.INTERNAL, owned.FAULT
SOURCES = dict(
    planner=ROOT/'src/disk_init_usercopy_plan_stack_v2.hepta',
    copyout=ROOT/'src/task_getrusage_owned_copyout_stack_v2.hepta',
    frame=ROOT/'src/task_getrusage_owned_frame_stack_v2.hepta')
ABI = ROOT/'compatibility/task-getrusage-stack-v2.json'
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def functions(raw):
    return planner.functions(raw)


def planner_source():
    original, original_contract = planner.compose()
    assert planner.SOURCE.read_bytes() == original
    bodies = functions(original)
    main = bodies[planner.EXPORT]
    old_owners = bodies['uc_owners']

    # Keep every packet operation and its original precedence, ending this
    # activation before the full owner graph is entered.
    packet = main.split(b'block validate(', 1)[0]
    packet = packet.replace(('fn '+planner.EXPORT+'(').encode(), b'fn uc2_packet(')
    packet = packet.replace(b'-> (u64) effects(read,write,trap)', b'-> (bool) effects(read,trap)', 1)
    final_branch = b'  branch uc_v55 validate(qowners,qplan,uc_v14,uc_v17,uc_v20) invalid()\n'
    assert packet.count(final_branch) == 1
    packet = packet.replace(final_branch, b'  ret(uc_v55)\n')
    packet += b'block invalid()\n  uc2_false:bool = const() {"value":false}\n  ret(uc2_false)\nend\n'

    # The request is stable throughout the call. Reload the three already
    # admitted fields after owner validation, then retain the old resolver.
    resolve = Function('uc2_resolve', (('request','readbuf'),('owners','readbuf'),('plan','mutbuf')))
    args = []
    for at in (16,24,32):
        args.append(resolve.call('ac_read','u64','request',resolve.const(at),resolve.const(8)))
    resolve.lines.append('  jump admitted(owners,plan,'+','.join(args)+')')
    resolved_body = main.split(b'block admitted(', 1)[1].split(b'block invalid()\n', 1)[0]
    resolve_raw = ('\n'.join(resolve.lines)+'\n').encode()+b'block admitted('+resolved_body
    resolve_raw += (b'block invalid_address()\n'
                    b'  uc2_fault:u64 = const() {"value":18446744073709551602}\n'
                    b'  ret(uc2_fault)\nend\n')

    # Preserve every metadata check as one exact prefix. Its stack is gone
    # before the unchanged ownership provider and active-table scan run.
    metadata = old_owners.split(b'block ownership(', 1)[0]
    metadata = metadata.replace(b'fn uc_owners(', b'fn uc2_metadata(', 1)
    split_branch = b'  branch uc_v179 ownership(owners) no()\n'
    assert metadata.count(split_branch) == 1
    metadata = metadata.replace(split_branch, b'  ret(uc_v179)\nend\n')
    following_body = b'block ownership('+old_owners.split(b'block ownership(',1)[1]
    ownership_body = following_body.split(b'block active(',1)[0]
    assert ownership_body.count(b'  branch uc_v191 active(oowners) no()\n') == 1
    ownership_body = ownership_body.replace(b'  branch uc_v191 active(oowners) no()\n',
                                             b'  ret(uc_v191)\nend\n')
    followup = (b'fn uc2_followup(oowners:readbuf) -> (bool) effects(read,trap) entry(ownership)\n'
                +ownership_body)
    active = b'block active('+following_body.split(b'block active(',1)[1]
    active = active.split(b'block no()\n',1)[0]+b'end\n'
    active = b'fn uc2_active(aowners:readbuf) -> (bool) effects(read,trap) entry(active)\n'+active

    check = Function('uc_owners', (('owners','readbuf'),), result='bool', effects=('read','trap'))
    good = check.call('uc2_metadata','bool','owners')
    check.branch(good,'following',('owners',),'no')
    check.block('following',(('following_owners','readbuf'),))
    good = check.call('uc2_followup','bool','following_owners')
    check.branch(good,'active',('following_owners',),'no')
    check.block('active',(('active_owners','readbuf'),))
    check.ret(check.call('uc2_active','bool','active_owners'))
    check.block('no'); check.ret(check.const(False,'bool'))

    entry = Function(planner.EXPORT,(('request','readbuf'),('owners','readbuf'),('plan','mutbuf')))
    good = entry.call('uc2_packet','bool','request','owners','plan')
    entry.branch(good,'owner',('request','owners','plan'),'invalid')
    entry.block('owner',(('owner_request','readbuf'),('owner_owners','readbuf'),('owner_plan','mutbuf')))
    good = entry.call('uc_owners','bool','owner_owners')
    entry.branch(good,'resolve',('owner_request','owner_owners','owner_plan'),'broken')
    entry.block('resolve',(('resolve_request','readbuf'),('resolve_owners','readbuf'),('resolve_plan','mutbuf')))
    entry.ret(entry.call('uc2_resolve','u64','resolve_request','resolve_owners','resolve_plan'))
    entry.block('invalid'); entry.ret(entry.const(INVALID))
    entry.block('broken'); entry.ret(entry.const(INTERNAL))
    replacement = entry.finish().encode()+packet+resolve_raw
    result = original.replace(main,replacement,1)
    result = result.replace(old_owners,check.finish().encode()+metadata+followup+active,1)
    new_bodies = functions(result)
    assert len(new_bodies) == len(bodies)+5
    for name, body in bodies.items():
        if name not in (planner.EXPORT,'uc_owners'):
            assert new_bodies[name] == body, name
    assert result.count(('"function":"'+planner.IMPORT+'"').encode()) == 1
    assert result.split(b'\n',3)[:3] == original.split(b'\n',3)[:3]
    return result


def shape_helper(name, params, sizes, version_root):
    f = Function(name,params,result='bool',effects=('read','trap'))
    checks = [f.op('compare.eq','bool',(f.op('buffer.len','usize',(root,)),f.const(size,'usize')))
              for (root,_),size in zip(params,sizes,strict=True)]
    f.branch(f.all(checks),'version',((version_root),),'no')
    typ = dict(params)[version_root]
    f.block('version',(('version_root',typ),))
    value = (frame.read(f,'version_root',0) if typ == 'mutbuf' else f.read('version_root',0))
    f.ret(f.op('compare.eq','bool',(value,f.const(1))))
    f.block('no'); f.ret(f.const(False,'bool'))
    return f.finish()


def copyout_source():
    roots = (('request','readbuf'),('owners','readbuf'),('work','mutbuf'))
    entry = Function(owned.EXPORT,roots,effects=('privilege','read','write','trap'))
    valid = entry.call('goc2_admit','bool','request','owners','work')
    entry.branch(valid,'projection',('request','owners','work'),'invalid')
    entry.block('projection',(('projection_request','readbuf'),('projection_owners','readbuf'),('projection_work','mutbuf')))
    code = entry.call('goc2_project','u64','projection_request','projection_work')
    okay = entry.op('compare.eq','bool',(code,entry.const(0)))
    entry.branch(okay,'planning',('projection_request','projection_owners','projection_work'),'returned',(code,))
    entry.block('planning',(('planning_request','readbuf'),('planning_owners','readbuf'),('planning_work','mutbuf')))
    entry.call('goc2_stage','u32','planning_request','planning_work')
    code = entry.call('goc2_plan','u64','planning_owners','planning_work')
    okay = entry.op('compare.eq','bool',(code,entry.const(0)))
    entry.branch(okay,'transfer',('planning_owners','planning_work'),'returned',(code,))
    entry.block('transfer',(('transfer_owners','readbuf'),('transfer_work','mutbuf')))
    entry.ret(entry.call('goc2_transfer','u64','transfer_owners','transfer_work'))
    entry.block('returned',(('returned_status','u64'),)); entry.ret('returned_status')
    entry.block('invalid'); entry.ret(entry.const(INVALID))

    project = Function('goc2_project',(('request','readbuf'),('work','mutbuf')))
    who = project.read('request',8)
    values = borrow(project,'request',24,264,False)
    projection = borrow(project,'work',0,288,True)
    code = project.call(owned.PROVIDER,'u64',who,values,projection)
    end(project,projection); end(project,values); project.ret(code)

    stage = Function('goc2_stage',(('request','readbuf'),('work','mutbuf')),result='u32')
    payload = borrow(stage,'work',0,144,False)
    dest = borrow(stage,'work',288,144,True)
    stage.call('goc_copy','u32',payload,dest)
    end(stage,dest); end(stage,payload)
    address = stage.read('request',16)
    fields = (stage.const(owned.REQUEST_MAGIC),stage.const(1),stage.const(1),address,
              stage.const(144),stage.const(0),stage.const(0),stage.const(0))
    for i,value in enumerate(fields): stage.write('work',4384+8*i,value)
    stage.ret(stage.const(0,'u32'))

    plan = Function('goc2_plan',(('owners','readbuf'),('work','mutbuf')))
    q = borrow(plan,'work',4384,64,False)
    out = borrow(plan,'work',4448,192,True)
    code = plan.call(owned.PLANNER,'u64',q,'owners',out)
    end(plan,out); end(plan,q)
    checks = [plan.op('compare.eq','bool',(code,plan.const(v))) for v in (0,INVALID,INTERNAL,FAULT)]
    known = checks[0]
    for check in checks[1:]: known = plan.op('bool.or','bool',(known,check))
    plan.ret(plan.op('select','u64',(known,code,plan.const(INTERNAL))))

    transfer = Function('goc2_transfer',(('owners','readbuf'),('work','mutbuf')),
                        effects=('privilege','read','write','trap'))
    planned = borrow(transfer,'work',4448,192,False)
    staged = borrow(transfer,'work',288,4096,True)
    count = transfer.call(owned.TERMINAL,'u64',planned,'owners',staged)
    end(transfer,staged)
    prefix = transfer.read(planned,40)
    end(transfer,planned)
    same = transfer.op('compare.eq','bool',(count,prefix))
    bounded = transfer.op('compare.le','bool',(prefix,transfer.const(144)))
    valid = transfer.op('bool.and','bool',(same,bounded))
    transfer.branch(valid,'accepted',(count,),'internal')
    transfer.block('accepted',(('accepted_count','u64'),))
    complete = transfer.op('compare.eq','bool',('accepted_count',transfer.const(144)))
    transfer.ret(transfer.op('select','u64',(complete,transfer.const(0),transfer.const(FAULT))))
    transfer.block('internal'); transfer.ret(transfer.const(INTERNAL))

    header = owned.source().split(b'fn ',1)[0]
    body = entry.finish()+shape_helper('goc2_admit',roots,(288,65600,4640),'request')
    body += project.finish()+stage.finish()+plan.finish()+transfer.finish()
    body += owned.HELPERS+owned.COPY.replace('rac_copy','goc_copy')
    body = body.replace('rr_read64','goc_read64').replace('rr_write64','goc_write64')
    return header+body.encode()


def frame_source():
    roots = (('raw','mutbuf'),('owners','readbuf'),('context','mutbuf'))
    entry = Function(frame.EXPORT,roots,effects=('privilege','read','write','trap'))
    good = entry.call('gof2_admit','bool','raw','owners','context')
    entry.branch(good,'prepare',('raw','owners','context'),'invalid')
    entry.block('prepare',(('prepare_raw','mutbuf'),('prepare_owners','readbuf'),('prepare_context','mutbuf')))
    code = entry.call('gof2_prepare','u64','prepare_raw','prepare_context')
    good = entry.op('compare.eq','bool',(code,entry.const(0)))
    entry.branch(good,'execute',('prepare_raw','prepare_owners','prepare_context'),'returned',(code,))
    entry.block('execute',(('execute_raw','mutbuf'),('execute_owners','readbuf'),('execute_context','mutbuf')))
    q = borrow(entry,'execute_context',272,288,False)
    work = borrow(entry,'execute_context',560,4640,True)
    code = entry.call(owned.EXPORT,'u64',q,'execute_owners',work)
    end(entry,work); end(entry,q)
    entry.ret(entry.call('gof2_finish','u64','execute_raw','execute_context',code))
    entry.block('returned',(('returned_status','u64'),)); entry.ret('returned_status')
    entry.block('invalid'); entry.ret(entry.const(INVALID))

    prepare = Function('gof2_prepare',(('raw','mutbuf'),('context','mutbuf')))
    zero = prepare.const(0)
    frame.write(prepare,'context',5200,zero); frame.write(prepare,'context',5208,zero)
    code = frame.apply_adapter(prepare,'raw','context')
    good = prepare.op('compare.eq','bool',(code,prepare.const(0,'u32')))
    prepare.branch(good,'number',('context',),'internal')
    prepare.block('number',(('number_context','mutbuf'),))
    number = prepare.op('int.cast','u32',(frame.read(prepare,'number_context',5216),),{'mode':'wrap'})
    good = prepare.op('compare.eq','bool',(number,prepare.const(98,'u32')))
    prepare.branch(good,'request',('number_context',),'unsupported')
    prepare.block('request',(('request_context','mutbuf'),))
    who = frame.read(prepare,'request_context',5240)
    destination = frame.read(prepare,'request_context',5248)
    frame.write(prepare,'request_context',272,prepare.const(1))
    frame.write(prepare,'request_context',280,who)
    frame.write(prepare,'request_context',288,destination)
    values = borrow(prepare,'request_context',8,264,False)
    request_values = borrow(prepare,'request_context',296,264,True)
    prepare.call('goc_copy','u32',values,request_values)
    end(prepare,request_values); end(prepare,values)
    prepare.ret(prepare.const(0))
    prepare.block('internal'); prepare.ret(prepare.const(INTERNAL))
    prepare.block('unsupported'); prepare.ret(prepare.const(frame.UNSUPPORTED))

    finish = Function('gof2_finish',(('raw','mutbuf'),('context','mutbuf'),('result','u64')))
    zero = finish.op('compare.eq','bool',('result',finish.const(0)))
    fault = finish.op('compare.eq','bool',('result',finish.const(FAULT)))
    good = finish.op('bool.or','bool',(zero,fault))
    finish.branch(good,'publish',('raw','context','result'),'classify',('raw','context','result'))
    finish.block('classify',(('classify_raw','mutbuf'),('classify_context','mutbuf'),('classify_result','u64')))
    invalid = finish.op('compare.eq','bool',('classify_result',finish.const(INVALID)))
    finish.branch(invalid,'selector',('classify_raw','classify_context','classify_result'),'internal')
    finish.block('selector',(('selector_raw','mutbuf'),('selector_context','mutbuf'),('selector_result','u64')))
    which = finish.op('int.cast','u32',(frame.read(finish,'selector_context',5240),),{'mode':'wrap'})
    checks = [finish.op('compare.eq','bool',(which,finish.const(v,'u32'))) for v in (0,1,0xffffffff)]
    supported = finish.op('bool.or','bool',(checks[0],checks[1]))
    supported = finish.op('bool.or','bool',(supported,checks[2]))
    finish.branch(supported,'internal',(),'publish',('selector_raw','selector_context','selector_result'))
    finish.block('publish',(('publish_raw','mutbuf'),('publish_context','mutbuf'),('publish_result','u64')))
    frame.write(finish,'publish_context',5200,finish.const(1))
    frame.write(finish,'publish_context',5208,'publish_result')
    code = frame.apply_adapter(finish,'publish_raw','publish_context')
    good = finish.op('compare.eq','bool',(code,finish.const(0,'u32')))
    finish.ret(finish.op('select','u64',(good,finish.const(0),finish.const(INTERNAL))))
    finish.block('internal'); finish.ret(finish.const(INTERNAL))

    owned_source = copyout_source()
    imports = owned_source.split(b'\n',5)[2:5]
    owned_body = owned_source.split(b'\n',5)[5]
    header = ('hia-asm.v1 '+owned.PROFILE+' selfhost_elf\nexports('+frame.EXPORT+')\n').encode()
    result = header+b'\n'.join(imports)+b'\n'+entry.finish().encode()
    result += shape_helper('gof2_admit',roots,(160,65600,5344),'context').encode()
    result += prepare.finish().encode()+finish.finish().encode()+owned_body+frame.adapter_body()
    assert result.count(b'\nimport ') == 3 and result.endswith(frame.adapter_body())
    assert result.count(owned_body) == 1
    return result


def generated():
    return dict(planner=planner_source(),copyout=copyout_source(),frame=frame_source())


def contract():
    raw = generated()
    return dict(schema='heptakernel.task-getrusage-stack-v2.v1',
        sources={role:dict(path=str(SOURCES[role].relative_to(ROOT)),bytes=len(data),sha256=sha(data))
                 for role,data in raw.items()},
        retained_sources={str(path.relative_to(ROOT)):owned.file_identity(str(path.relative_to(ROOT)))
                          for path in (owned.SOURCE,frame.SOURCE,planner.SOURCE,frame.ADAPTER,
                                       ROOT/'src/disk_init_anon_ownership.hepta')},
        author=owned.file_identity(str(Path(__file__).resolve().relative_to(ROOT))),
        abi_unchanged=dict(planner=[64,65600,192],copyout=[288,65600,4640],frame=[160,65600,5344]),
        exports=dict(planner=planner.EXPORT,copyout=owned.EXPORT,frame=frame.EXPORT),
        ordinary_providers=dict(ownership_unchanged=True,values_unchanged=True,rusage_unchanged=True,
                                planner_variant='sequential-stack-v2'),
        privileged_terminal_unchanged=True,ordinary_gate_capacity=24,production_objects_per_graph=6,
        external_imports_unchanged=True,frame_adapter_private_rename_only=True,
        planner_untouched_function_count=len(functions(planner.SOURCE.read_bytes()))-2,
        sequencing=['validate exact root extents and packet', 'return metadata validation activation',
                    'call unchanged ownership provider', 'check unchanged active-table mapping',
                    'resolve and publish with unchanged helpers'],
        stack=dict(capacity_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
                   formula='3 * (reachable_stack_bytes + 8) + 4096',
                   native_measurement_required=True,capacity_increased=False),
        stable_exclusive_roots_required=True,planner_request_reloaded_after_owner_validation=True,
        runtime_activation=False,live_accounting=False,guest_qualified=False,full_linux_acceptance='HOLD')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument('--write',action='store_true'); g.add_argument('--check',action='store_true')
    args = p.parse_args()
    blobs = generated(); metadata=(json.dumps(contract(),indent=2,sort_keys=True)+'\n').encode()
    if args.write:
        for role,data in blobs.items(): SOURCES[role].write_bytes(data)
        ABI.write_bytes(metadata)
    else:
        for role,data in blobs.items(): assert SOURCES[role].read_bytes() == data
        assert ABI.read_bytes() == metadata
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH',sources={r:sha(d) for r,d in blobs.items()},
                         native_entries=0,compiler_invocations=0),sort_keys=True))


if __name__ == '__main__': main()
