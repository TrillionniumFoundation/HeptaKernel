#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run finite real shared-v2 planner/transfer guests on unchanged brk objects."""
from __future__ import annotations
import argparse,gzip,json,struct,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('shared-v2 guest requires assertions')
sys.path.insert(0,str(Path(__file__).resolve().parent))
import disk_init_shared_usercopy_guest_support as support
SCHEMA='heptakernel.shared-usercopy-v2-physical-qualification.v1'
QEMU_WRAPPER_SHA256='ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'
QEMU_BINARY_SHA256='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
identity,save,sha=support.identity,support.save,support.sha

def artifacts(output):
    output=Path(output)
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*'))
            if p.is_file() and p!=output/'report.json'}

def qemu_identity(qemu):
    path=Path(qemu).resolve();binary=path.parent/'usr/bin/qemu-system-x86_64'
    result=dict(launcher=identity(path),binary=identity(binary))
    assert result['launcher']['sha256']==QEMU_WRAPPER_SHA256
    assert result['binary']['sha256']==QEMU_BINARY_SHA256
    return result

def arguments(qemu,board,image,trace):
    assert board in ('pc','q35')
    return [str(qemu),'-machine',board+',accel=tcg','-cpu','max','-m','128M','-smp','1',
        '-nodefaults','-display','none','-serial','none','-monitor','none','-no-reboot',
        '-kernel',str(image),'-device','isa-debug-exit,iobase=0xf4,iosize=0x04',
        '-debugcon','file:'+str(trace),'-global','isa-debugcon.iobase=0xe9']

def saved_controls(env,program,raw):
    step=next(i for i,r in enumerate(program['plan']) if r['words'][0]==2)
    at=(2*step+1)*support.RECORD_BYTES
    offsets=dict(return_status=at+40,stack_pointer=at+56,cr3=at+64,callee_register=at+80,
        terminal_entries=at+136,owner_guard=at+160,
        pool_byte=at+160+support.OWNER_BYTES+64+support.PAGING_BYTES+32,
        stage_guard=at+160+sum(list(support.ROOT_SIZES.values())[:5]))
    result=[]
    for name,offset in offsets.items():
        altered=bytearray(raw);altered[offset]^=1
        try:support.observe(env,program,bytes(altered))
        except (AssertionError,ValueError,KeyError,IndexError,struct.error) as error:
            result.append(dict(name=name,offset=offset,original_byte=raw[offset],altered_byte=altered[offset],
                status='REJECTED',raw_sha256=sha(altered),error=repr(error)))
        else:raise AssertionError(('saved trace mutation accepted',name))
    assert len(result)==8
    return result

def scope_record():
    return dict(physical_shared_usercopy_component=True,real_native_brk_attach_and_heap_transactions=True,
        planner_and_terminal_both_executed_in_guest=True,ordinary_and_privileged_objects=10,
        original_brk_objects_unchanged=True,host_privileged_calls=0,default_syscall12_qualified=False,
        default_usercopy_route_qualified=False,full_default_runtime_stack_proved=False,
        SMP_or_concurrent_mutation_qualified=False,full_linux_acceptance='HOLD')

def verify_saved(path):
    path=Path(path).resolve();before=identity(path);r=json.loads(path.read_bytes());out=path.parent
    assert r['schema']==SCHEMA and r['status']=='PASS' and Path(r['output'])==out
    assert identity(r['brk_native_report']['path'])==r['brk_native_report']
    assert identity(r['new_components_report']['path'])==r['new_components_report']
    env=support.load(r['brk_native_report']['path'],r['new_components_report']['path'])
    assert r['source_inputs']==support.sources(env)
    for i,(name,row) in enumerate(sorted(r['source_inputs'].items())):
        p=out/'source-inputs'/('%04d-'%i+Path(name).name)
        assert r['source_snapshots'][name]==identity(p) and p.read_bytes()==Path(name).read_bytes()
    qemu=Path(r['qemu']['launcher']['path']);assert r['qemu']==qemu_identity(qemu)
    assert r['python']==identity(sys.executable)
    assert r['scopes'] and len(set(r['scopes']))==len(r['scopes'])
    assert [(g['scope'],g['board']) for g in r['guests']]==[(s,b) for s in r['scopes'] for b in ('pc','q35')]
    programs={}
    for scope in r['scopes']:
        p=out/'programs'/scope/'build-report.json';assert r['programs'][scope]==identity(p)
        programs[scope]=support.verify_program(env,json.loads(p.read_bytes()))
    totals=dict(guest_boots=0,planner_entries=0,terminal_entries=0,brk_attach_entries=0,brk_entries=0,
                physical_transactions=0,terminal_refusals=0,complete_root_bytes_compared=0,saved_refusals=0)
    for g in r['guests']:
        scope,board=g['scope'],g['board'];directory=out/'guests'/(scope+'-'+board)
        cmd=json.loads((directory/'command.json').read_bytes());assert g['command']==cmd
        assert cmd['argv']==arguments(qemu,board,Path(programs[scope]['output'])/'guest32.elf',directory/'debugcon.bin')
        assert cmd['returncode']==33 and cmd['started_ns']<=cmd['ended_ns']
        for stream in ('stdout','stderr'):
            assert cmd[stream]==identity(directory/('qemu.'+stream))
            assert (directory/('qemu.'+stream)).read_bytes()==b''
        raw=(directory/'debugcon.bin').read_bytes();assert g['trace']==identity(directory/'debugcon.bin')
        assert g['compressed_trace']==identity(directory/'debugcon.bin.gz')
        assert gzip.decompress((directory/'debugcon.bin.gz').read_bytes())==raw
        observed=support.observe(env,programs[scope],raw)
        assert g['observation']==identity(directory/'observation.json')
        assert json.loads((directory/'observation.json').read_bytes())==observed
        controls=saved_controls(env,programs[scope],raw)
        assert g['saved_controls']==identity(directory/'saved-controls.json')
        assert json.loads((directory/'saved-controls.json').read_bytes())==controls
        totals['guest_boots']+=1
        for n in ('planner_entries','terminal_entries','brk_entries'):
            totals[n]+=observed['guest_'+n]
        totals['brk_attach_entries']+=observed['guest_attach_entries']
        totals['physical_transactions']+=len(observed['physical_transactions'])
        totals['terminal_refusals']+=sum(x['status']<0 for x in observed['terminal_returns'])
        totals['complete_root_bytes_compared']+=observed['complete_root_bytes_compared']
        totals['saved_refusals']+=len(controls)
    assert r['counts']==totals and r['scope']==scope_record()
    assert r['source_inputs']==support.sources(env)
    assert r['artifacts']==artifacts(out) and identity(path)==before
    return r

def run(output,brk_report,components_report,qemu,scopes):
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    r=dict(schema=SCHEMA,status='RUNNING',output=str(out),scopes=scopes,programs={},guests=[],scope=scope_record())
    try:
        brk_report=Path(brk_report).resolve();components_report=Path(components_report).resolve()
        r.update(brk_native_report=identity(brk_report),new_components_report=identity(components_report))
        env=support.load(brk_report,components_report)
        r['source_inputs']=support.sources(env);r['source_snapshots']={}
        for i,(name,row) in enumerate(sorted(r['source_inputs'].items())):
            p=out/'source-inputs'/('%04d-'%i+Path(name).name);p.parent.mkdir(exist_ok=True)
            p.write_bytes(Path(name).read_bytes());assert sha(p.read_bytes())==row['sha256']
            r['source_snapshots'][name]=identity(p)
        r['qemu']=qemu_identity(qemu);r['python']=identity(sys.executable)
        for scope in scopes:
            program=support.build(out/'programs'/scope,env,scope)
            support.verify_program(env,program)
            r['programs'][scope]=identity(Path(program['output'])/'build-report.json')
            for board in ('pc','q35'):
                d=out/'guests'/(scope+'-'+board);d.mkdir(parents=True,exist_ok=False)
                trace=d/'debugcon.bin';argv=arguments(Path(qemu).resolve(),board,Path(program['output'])/'guest32.elf',trace)
                cmd=dict(argv=argv,started_ns=time.time_ns(),returncode=None)
                guest=dict(scope=scope,board=board,command=cmd);r['guests'].append(guest);save(out/'report.json',r)
                try:
                    with (d/'qemu.stdout').open('wb') as stdout,(d/'qemu.stderr').open('wb') as stderr:
                        result=subprocess.run(argv,stdout=stdout,stderr=stderr,timeout=180)
                    cmd['returncode']=result.returncode
                finally:
                    cmd.update(ended_ns=time.time_ns(),stdout=identity(d/'qemu.stdout'),stderr=identity(d/'qemu.stderr'))
                    save(d/'command.json',cmd)
                    if trace.is_file():
                        raw=trace.read_bytes();guest['trace']=identity(trace)
                        (d/'debugcon.bin.gz').write_bytes(gzip.compress(raw,mtime=0));guest['compressed_trace']=identity(d/'debugcon.bin.gz')
                    save(out/'report.json',r)
                assert result.returncode==33,(scope,board,result.returncode)
                observed=support.observe(env,program,raw);save(d/'observation.json',observed)
                guest['observation']=identity(d/'observation.json')
                controls=saved_controls(env,program,raw);save(d/'saved-controls.json',controls)
                guest['saved_controls']=identity(d/'saved-controls.json')
                save(out/'report.json',r)
                print(json.dumps(dict(scope=scope,board=board,status='PASS',planner_entries=observed['guest_planner_entries'],terminal_entries=observed['guest_terminal_entries'])),flush=True)
        totals=dict(guest_boots=len(r['guests']),planner_entries=0,terminal_entries=0,brk_attach_entries=0,brk_entries=0,
            physical_transactions=0,terminal_refusals=0,complete_root_bytes_compared=0,saved_refusals=0)
        for guest in r['guests']:
            o=json.loads(Path(guest['observation']['path']).read_bytes())
            for n in ('planner_entries','terminal_entries','brk_entries'):totals[n]+=o['guest_'+n]
            totals['brk_attach_entries']+=o['guest_attach_entries']
            totals['physical_transactions']+=len(o['physical_transactions'])
            totals['terminal_refusals']+=sum(x['status']<0 for x in o['terminal_returns'])
            totals['complete_root_bytes_compared']+=o['complete_root_bytes_compared']
            totals['saved_refusals']+=len(json.loads(Path(guest['saved_controls']['path']).read_bytes()))
        assert support.sources(env)==r['source_inputs']
        r.update(status='PASS',counts=totals,artifacts=artifacts(out));save(out/'report.json',r)
        verify_saved(out/'report.json')
    except BaseException as e:r.update(status='FAIL',error=repr(e));traceback.print_exc();raise
    finally:save(out/'report.json',r)
    print(json.dumps(dict(status=r['status'],output=str(out),counts=r['counts'])),flush=True)
    return r

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--verify-report',type=Path)
    p.add_argument('--brk-native-report',type=Path);p.add_argument('--components-report',type=Path)
    p.add_argument('--qemu',type=Path);p.add_argument('--output',type=Path)
    p.add_argument('--scope',action='append',choices=('heap-stale','initial-anonymous'))
    a=p.parse_args()
    if a.verify_report:
        r=verify_saved(a.verify_report);print(json.dumps(dict(status='SAVED_VERIFIED',report=str(a.verify_report),counts=r['counts'])));return
    assert all((a.brk_native_report,a.components_report,a.qemu,a.output))
    run(a.output,a.brk_native_report,a.components_report,a.qemu,a.scope or ['heap-stale','initial-anonymous'])
if __name__=='__main__':main()
