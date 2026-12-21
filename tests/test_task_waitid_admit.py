#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded native waitid scalar admission and separately identified Linux reference."""
from __future__ import annotations
import argparse, ctypes, errno, hashlib, json, os, platform, random, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Waitid admission tests require assertions')
ROOT=Path(__file__).resolve().parents[1]
MASK64=(1<<64)-1
EINVAL=(-errno.EINVAL)&MASK64
SCHEMA='heptakernel.task-waitid-admission-host.v1'
GUARD=64

def dump(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')

def identity(path):
    p=Path(path).resolve();raw=p.read_bytes()
    return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def case(name,which,pid,options,raw_size=24,output_size=32):
    return dict(name=name,raw=struct.pack('<QQQ',which&MASK64,pid&MASK64,options&MASK64).hex(),
        raw_size=raw_size,output_size=output_size)

def cases():
    rows=[]
    flags=(1,2,4,8,0x1000000,0x20000000,0x40000000,0x80000000)
    for bits in range(256):
        options=sum(value for i,value in enumerate(flags) if bits&(1<<i))
        rows.append(case(f'flags-{bits}',0,MASK64,options))
        rows.append(case(f'flags-high-{bits}',1<<32,MASK64,options|(0xa55a5aa5<<32)))
    for bit in range(32):
        if (1<<bit) not in flags:
            rows.append(case(f'illegal-bit-{bit}',0,1,4|(1<<bit)))
    selectors=(0,1,2,3,4,0x7fffffff,0x80000000,0xffffffff)
    pids=(0,1,0x7fffffff,0x80000000,0xffffffff,1<<32,(1<<32)+1,MASK64)
    for which in selectors:
        for pid in pids:
            for options in (0,1,4,0x0100000a):
                rows.append(case(f'selector-{which:x}-{pid:x}-{options:x}',which,pid,options))
    rng=random.Random(0x284970)
    for i in range(256):
        which=rng.choice((0,1,2,3,4,0xffffffff))|(rng.getrandbits(32)<<32)
        pid=rng.getrandbits(64)
        options=rng.choice((1,2,4,8,0x01000004,0xe100000f,rng.getrandbits(32)))|(rng.getrandbits(32)<<32)
        rows.append(case(f'seeded-{i}',which,pid,options))
    for raw_size in (0,23,24,25,48):
        for output_size in (0,31,32,33,48):
            rows.append(case(f'shape-{raw_size}-{output_size}',1,17,4,raw_size,output_size))
    assert len(rows)==1073 and len({row['name'] for row in rows})==len(rows)
    return rows

def expected(row):
    if (row['raw_size'],row['output_size'])!=(24,32):
        return EINVAL,None
    which,pid,options=struct.unpack('<QQQ',bytes.fromhex(row['raw']))
    selector=ctypes.c_int32(which).value
    signed_pid=ctypes.c_int32(pid).value
    bits={i for i in range(32) if options&(1<<i)}
    allowed={0,1,2,3,24,29,30,31}
    predicates={0:lambda _:True,1:lambda value:value>0,2:lambda value:value>=0,3:lambda value:value>=0}
    if not bits.issubset(allowed) or not bits.intersection({1,2,3}):
        return EINVAL,None
    if selector not in predicates or not predicates[selector](signed_pid):
        return EINVAL,None
    return 0,struct.pack('<QQQQ',1,selector,0 if selector==0 else pid&0xffffffff,options&0xffffffff)

def roots(row,index):
    raw_size=max(24,row['raw_size']);out_size=max(32,row['output_size'])
    raw=bytearray((j*71+index*13+19)&255 for j in range(GUARD+raw_size+GUARD))
    out=bytearray((j*53+index*17+97)&255 for j in range(GUARD+out_size+GUARD))
    raw[GUARD:GUARD+24]=bytes.fromhex(row['raw'])
    if index%3==0:out[GUARD:GUARD+8]=struct.pack('<Q',1)
    return bytes(raw),bytes(out)

def expected_after(row,before):
    status,normalized=expected(row)
    out=bytearray(before)
    if status==0:out[GUARD:GUARD+32]=normalized
    return status,bytes(out)

def reference_cases():
    invalid=[row for row in cases() if (row['raw_size'],row['output_size'])==(24,32)
        and expected(row)[0]==EINVAL]
    selected=invalid[:64]+[r for r in invalid if r['name'].startswith('illegal-bit-')]
    selected+=invalid[-48:]
    unique={row['name']:row for row in selected}
    result=[dict(row,expected_errno=errno.EINVAL) for row in unique.values()]
    for which,pid in ((0,0),(0,MASK64),(1,1),(1,0x7fffffff),(2,0),(2,0x7fffffff)):
        for high in (0,0xa55a5aa5):
            row=case(f'linux-no-child-{which}-{pid:x}-{high:x}',which|(high<<32),pid,5|(high<<32))
            assert expected(row)[0]==0
            result.append(dict(row,expected_errno=errno.ECHILD))
    return result

def linux_reference(path):
    result=dict(schema='heptakernel.waitid-scalar-host-linux-reference.v1',status='FAIL',
        kernel=dict(zip(('sysname','nodename','release','version','machine'),os.uname())),
        pinned_kernel_executed=False,pinned_source_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
        observations=[],new_children_created=0,actual_waitid_syscalls=0,
        attempted_waitpid_probe_calls=0,completed_waitpid_probe_calls=0,
        child_absence_probes=[])
    output=Path(path);output.parent.mkdir(parents=True,exist_ok=True)
    dump(output,result)
    def require_child_free(phase):
        # The optional procfs children file is absent on some Linux builds.
        # ECHILD from this dedicated process's nonblocking waitpid proves that
        # the reference has no waitable children without depending on procfs.
        result['attempted_waitpid_probe_calls']+=1
        dump(output,result)
        probe=dict(phase=phase,pid=-1,options=os.WNOHANG)
        try:
            waited=os.waitpid(-1,os.WNOHANG)
        except OSError as error:
            probe.update(return_value=None,errno=error.errno)
        else:
            probe.update(return_value=list(waited),errno=0)
        result['completed_waitpid_probe_calls']+=1
        result['child_absence_probes'].append(probe)
        dump(output,result)
        assert probe['return_value'] is None and probe['errno']==errno.ECHILD
    try:
        assert sys.platform=='linux' and platform.machine()=='x86_64'
        require_child_free('before-waitid')
        libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long
        for row in reference_cases():
            raw=bytes.fromhex(row['raw']);which,pid,options=struct.unpack('<QQQ',raw)
            original=bytes([0xa7])*(GUARD+128+GUARD)
            region=ctypes.create_string_buffer(original,len(original));address=ctypes.addressof(region)+GUARD
            ctypes.set_errno(0)
            returned=libc.syscall(ctypes.c_long(247),ctypes.c_uint64(which),ctypes.c_uint64(pid),
                ctypes.c_void_p(address),ctypes.c_uint64(options),ctypes.c_void_p(0))
            result['actual_waitid_syscalls']+=1
            observed_errno=ctypes.get_errno();after=bytes(region)
            result['observations'].append(dict(case=row,return_value=returned,errno=observed_errno,
                before=original.hex(),after=after.hex()))
            dump(output,result)
            assert returned==-1 and observed_errno==row['expected_errno']
            assert after[:GUARD]==original[:GUARD] and after[-GUARD:]==original[-GUARD:]
        require_child_free('after-waitid')
        result.update(status='PASS',actual_waitid_syscalls=len(result['observations']))
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        dump(output,result)
    return result

def source_inputs(build):
    paths=set(build.source_paths())|{Path(__file__).resolve()}
    return {str(p.relative_to(ROOT)):identity(p) for p in sorted(paths)}

def replay(report):
    assert report['schema']==SCHEMA and report['status']=='PASS'
    output=Path(report['output'])
    fixtures=json.loads((output/'cases.json').read_text());assert fixtures==cases()
    logs=[json.loads(line) for line in (output/'native-trace.jsonl').read_text().splitlines()]
    assert len(logs)==2*len(fixtures)
    for i,row in enumerate(fixtures):
        attempt,complete=logs[2*i:2*i+2];raw,out=roots(row,i)
        assert attempt['kind']=='attempt' and complete['kind']=='complete'
        assert attempt['index']==complete['index']==i
        assert attempt['case']==row
        assert attempt['raw_before']==raw.hex() and attempt['output_before']==out.hex()
        ra=int(attempt['raw_address']);oa=int(attempt['output_address'])
        assert ra>=GUARD and oa>=GUARD
        assert ra-GUARD+len(raw)<=oa-GUARD or oa-GUARD+len(out)<=ra-GUARD
        assert complete['raw_after']==raw.hex()
        expected_return,expected_out=expected_after(row,out)
        assert complete['return_u64_hex']==f'{expected_return:016x}'
        assert complete['output_after']==expected_out.hex()
    reference=json.loads((output/'linux-reference.json').read_text())
    assert reference['status']=='PASS' and reference['pinned_kernel_executed'] is False
    assert reference['attempted_waitpid_probe_calls']==reference['completed_waitpid_probe_calls']==2
    assert reference['child_absence_probes']==[
        dict(phase=phase,pid=-1,options=os.WNOHANG,return_value=None,errno=errno.ECHILD)
        for phase in ('before-waitid','after-waitid')]
    assert reference['actual_waitid_syscalls']==len(reference['observations'])
    assert [r['case'] for r in reference['observations']]==reference_cases()
    for observed in reference['observations']:
        assert observed['return_value']==-1 and observed['errno']==observed['case']['expected_errno']
        before=bytes.fromhex(observed['before']);after=bytes.fromhex(observed['after'])
        assert len(before)==len(after)==256
        assert before[:GUARD]==after[:GUARD] and before[-GUARD:]==after[-GUARD:]
    assert report['attempted_native_entries']==report['completed_native_entries']==len(fixtures)
    assert report['host_linux_waitid_syscalls']==len(reference['observations'])
    assert report['runtime_qualified'] is report['default_waitid_route_changed'] is False
    assert report['guest_executions']==report['privileged_operations_executed']==0
    assert report['full_linux_acceptance']=='HOLD'
    return report

def verify_saved(path):
    sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
    import task_waitid_admit_build_support as build
    report=json.loads(Path(path).read_text())
    output=Path(report['output']).resolve()
    assert set(report['files'])=={p.name for p in output.iterdir() if p.is_file() and p.name!='report.json'}
    for name,row in report['files'].items():
        assert Path(row['path'])==output/name and identity(row['path'])==row
    assert source_inputs(build)==report['source_inputs']
    native=json.loads(Path(report['native_report']['path']).read_text())
    assert identity(report['native_report']['path'])==report['native_report']
    build.verify(native)
    assert report['library_before']==report['library_after']==identity(native['shared_library']['path'])
    assert report['loaded_text_before_sha256']==report['loaded_text_after_sha256']==native['caller']['text_sha256']
    replay(report)
    return report

def run(native_report,output):
    sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
    import task_waitid_admit_build_support as build
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),attempted_native_entries=0,
        completed_native_entries=0,host_linux_waitid_syscalls=0,privileged_operations_executed=0,
        guest_executions=0,runtime_qualified=False,default_waitid_route_changed=False,
        full_linux_acceptance='HOLD')
    dump(output/'report.json',report)
    try:
        native=json.loads(Path(native_report).read_text());build.verify(native)
        report['native_report']=identity(native_report)
        report['source_inputs']=source_inputs(build)
        dump(output/'cases.json',cases())
        library_path=Path(native['shared_library']['path'])
        report['library_before']=identity(library_path)
        library=ctypes.CDLL(str(library_path))
        fn=getattr(library,build.EXPORT)
        fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t]
        fn.restype=ctypes.c_uint64
        parsed=build.elf(library_path.read_bytes());section=parsed['sections']['.text']
        base=ctypes.cast(fn,ctypes.c_void_p).value-parsed['symbols'][build.EXPORT]['value']
        loaded=lambda:ctypes.string_at(base+section['address'],section['size'])
        before_text=loaded();assert before_text==section['data']
        report['loaded_text_before_sha256']=hashlib.sha256(before_text).hexdigest()
        with (output/'native-trace.jsonl').open('x') as trace:
            for i,row in enumerate(cases()):
                raw,out=roots(row,i)
                raw_region=ctypes.create_string_buffer(raw,len(raw));out_region=ctypes.create_string_buffer(out,len(out))
                raw_address=ctypes.addressof(raw_region)+GUARD
                out_address=ctypes.addressof(out_region)+GUARD
                assert raw_address-GUARD+len(raw)<=out_address-GUARD or out_address-GUARD+len(out)<=raw_address-GUARD
                trace.write(json.dumps(dict(kind='attempt',index=i,case=row,
                    raw_address=str(raw_address),output_address=str(out_address),
                    raw_before=raw.hex(),output_before=out.hex()),sort_keys=True)+'\n')
                trace.flush();report['attempted_native_entries']+=1
                returned=fn(raw_address,row['raw_size'],out_address,row['output_size'])
                report['completed_native_entries']+=1
                raw_after=bytes(raw_region);out_after=bytes(out_region)
                trace.write(json.dumps(dict(kind='complete',index=i,return_u64_hex=f'{returned:016x}',
                    raw_after=raw_after.hex(),output_after=out_after.hex()),sort_keys=True)+'\n')
                trace.flush()
                expected_return,expected_out=expected_after(row,out)
                assert returned==expected_return and raw_after==raw and out_after==expected_out,row['name']
        after_text=loaded();assert after_text==before_text
        report['loaded_text_after_sha256']=hashlib.sha256(after_text).hexdigest()
        report['library_after']=identity(library_path);assert report['library_after']==report['library_before']
        command=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),
            '--linux-reference-output',str(output/'linux-reference.json')]
        dump(output/'linux-reference-command.json',dict(argv=command,timeout_seconds=20))
        report['host_reference_launch_attempted']=True
        with (output/'linux-reference.stdout').open('xb') as stdout,(output/'linux-reference.stderr').open('xb') as stderr:
            completed=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                timeout=20,check=False)
        dump(output/'linux-reference-status.json',dict(exit_code=completed.returncode))
        assert completed.returncode==0
        reference=json.loads((output/'linux-reference.json').read_text())
        assert reference['status']=='PASS'
        report['host_linux_waitid_syscalls']=reference['actual_waitid_syscalls']
        assert report['source_inputs']==source_inputs(build)
        report['files']={p.name:identity(p) for p in sorted(output.iterdir()) if p.is_file() and p.name!='report.json'}
        report['status']='PASS';replay(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        if report.get('host_reference_launch_attempted'):
            try:
                last_reference=json.loads((output/'linux-reference.json').read_text())
                recorded=last_reference['actual_waitid_syscalls']
                assert type(recorded) is int and recorded>=len(last_reference['observations'])
                report['host_linux_waitid_syscalls']=recorded
                report['host_reference_status']=last_reference['status']
                report['host_reference_count_state']='recorded_returns'
            except Exception as observation_error:
                report['host_linux_waitid_syscalls']=None
                report['host_reference_count_state']='unobserved'
                report['host_reference_observation_error']=repr(observation_error)
        dump(output/'report.json',report)
    verify_saved(output/'report.json')
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--linux-reference-output',type=Path)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    args=parser.parse_args()
    if args.linux_reference_output:
        result=linux_reference(args.linux_reference_output)
    elif args.verify_only:
        result=verify_saved(args.verify_only)
    elif args.prepare_only:
        if not args.output:parser.error('--prepare-only requires --output')
        args.output.mkdir(parents=True,exist_ok=False);dump(args.output/'cases.json',cases())
        result=dict(status='PREPARED',cases=len(cases()),native_entries=0,linux_waitid_syscalls=0)
        dump(args.output/'report.json',result)
    else:
        if not args.native_report or not args.output:parser.error('requires --native-report and --output')
        result=run(args.native_report,args.output)
    print(json.dumps({k:v for k,v in result.items() if k in
        ('status','cases','attempted_native_entries','completed_native_entries','host_linux_waitid_syscalls','actual_waitid_syscalls')}))
if __name__=='__main__':main()
