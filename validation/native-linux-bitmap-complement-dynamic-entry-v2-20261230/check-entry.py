#!/usr/bin/env python3
"""Check dynamic complement Make routes and replay its complete original campaign."""
from pathlib import Path
import hashlib,json,os,shlex,subprocess,sys,time
ROOT=Path('/tmp/heptakernel-0095-review')
OUTPUT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from runtime_build_processes import wait_without_reaping,stop_process_group

def identity(path):
    data=path.read_bytes()
    return dict(path=str(path),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())

def main():
    env=dict(os.environ,LC_ALL='C',LANG='C');routes=[]
    components=['bitmap-complement-dynamic-v2']
    for fragment in (False,True):
        prefix=['make','--no-print-directory','-n']
        if fragment:prefix+=['-f','tools/linux_bitmap_native_v2.mk']
        for component in components:
            stem=component.replace('-','_');script='tests/test_linux_'+stem+'_native.py'
            argv=prefix+['qualify-linux-'+component,'HIA_BITMAP_CORE_COMPILER=/qualified path/core',
                         'HIA_BITMAP_DISJOINT_DIR=/qualified path/disjoint','HIA_BITMAP_NATIVE_WORK=/fresh path/work']
            result=subprocess.run(argv,cwd=ROOT,env=env,capture_output=True,text=True,timeout=30,check=True)
            assert result.stderr==''
            lines=[shlex.split(line) for line in result.stdout.splitlines()]
            assert len(lines)==8 and lines[:2]==[['mkdir','-p','/fresh path/work'],['mkdir','/fresh path/work/'+component]]
            reference='tests/test_linux_bitmap_value_v1_reference.py' if component=='bitmap-word-access-v1' else 'tests/test_linux_'+stem+'_reference.py'
            assert [line[4] for line in lines[2:]]==['tools/author_linux_'+stem+'.py',
                'tests/test_linux_'+stem+'_cases.py',reference,script,script,script]
            assert all(line[:4]==['/usr/bin/python3','-I','-S','-B'] for line in lines[2:])
            for line in lines[2:]:assert (ROOT/line[4]).is_file()
            assert lines[5][5:]==['--build','--core-compiler','/qualified path/core','--disjoint-compiler-dir',
                '/qualified path/disjoint','--output','/fresh path/work/'+component+'/build']
            assert lines[6][5:]==['--run','/fresh path/work/'+component+'/build/report.json','--output',
                '/fresh path/work/'+component+'/native']
            assert lines[7][5:]==['--replay','/fresh path/work/'+component+'/native/report.json','--output',
                '/fresh path/work/'+component+'/replay']
            routes.append(dict(fragment=fragment,target='qualify-linux-'+component,argv=argv,commands=lines))
            argv=prefix+['replay-linux-'+component,'HIA_BITMAP_REPLAY_REPORT=/original path/native/report.json',
                         'HIA_BITMAP_REPLAY_WORK=/fresh path/replay']
            result=subprocess.run(argv,cwd=ROOT,env=env,capture_output=True,text=True,timeout=30,check=True)
            assert result.stderr==''
            lines=[shlex.split(line) for line in result.stdout.splitlines()]
            assert lines==[['/usr/bin/python3','-I','-S','-B',script,'--replay',
                '/original path/native/report.json','--output','/fresh path/replay/'+component]]
            routes.append(dict(fragment=fragment,target='replay-linux-'+component,argv=argv,commands=lines))
    original=Path('/home/agent/heptakernel-0095-complement-dynamic-v2-native-r1/report.json');before=identity(original)
    work=Path('/home/agent/heptakernel-0095-complement-dynamic-v2-make-r1');assert not work.exists();work.mkdir()
    argv=['make','--no-print-directory','replay-linux-bitmap-complement-dynamic-v2',
          'HIA_BITMAP_REPLAY_REPORT='+str(original),'HIA_BITMAP_REPLAY_WORK='+str(work/'replay')]
    (OUTPUT/'make-replay.command.json').write_text(json.dumps(dict(argv=argv,cwd=str(ROOT),locale='C'),sort_keys=True,indent=2)+'\n')
    process=None;started=time.monotonic();error=None
    with (OUTPUT/'make-replay.stdout').open('wb') as stdout,(OUTPUT/'make-replay.stderr').open('wb') as stderr:
        try:
            process=subprocess.Popen(argv,cwd=ROOT,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
            wait_without_reaping(process,240)
        except BaseException as exc:
            error=repr(exc);raise
        finally:
            cleanup=stop_process_group(process)
            record=dict(argv=argv,cwd=str(ROOT),seconds=time.monotonic()-started,error=error,
                returncode=process.returncode if process else None,owned_process_group_cleaned=cleanup)
            (OUTPUT/'make-replay.process.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    assert process.returncode==0 and (OUTPUT/'make-replay.stderr').stat().st_size==0
    assert identity(original)==before
    report_path=work/'replay/bitmap-complement-dynamic-v2/report.json';report=json.loads(report_path.read_text());audit=report['execution_audit']
    assert report['status']=='PASS' and report['replayed_hia_calls']==7367 and report['replayed_original_c_calls']==6174
    assert audit['rejected_attempts']==0 and len(audit['static_decoder_events'])==27
    assert all(audit[k]==0 for k in ['new_ctypes_library_loads','new_subject_compiler_processes','new_subject_entry_calls'])
    assert all(report[k]==0 for k in ['new_compilers','new_guests','new_library_loads','new_original_c_calls','new_subject_calls'])
    for name in ('report.json','execution-audit.jsonl'):
        source=report_path.parent/name;(OUTPUT/('make-replay-'+name)).write_bytes(source.read_bytes())
    result=dict(schema='heptakernel.bitmap-complement-dynamic-make-route-review.v2',status='PASS',routes=routes,
        actual_make_saved_replay=record,original_native_report=before,saved_report=identity(report_path),
        new_subject_calls=0,new_compilers=0,new_library_loads=0,new_guests=0,static_decoder_processes=27,
        default_target='production-kernel',default_runtime_objects=102,full_linux_acceptance='HOLD',
        source_files={str(path.relative_to(ROOT)):identity(path) for path in
            [ROOT/'Makefile',ROOT/'tools/linux_bitmap_native_v2.mk',ROOT/'docs/native-linux-bitmap-make-v2.md',ROOT/'README.md',ROOT/'compatibility/coverage.json',Path(__file__).resolve()]})
    (OUTPUT/'entry-review.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',actual_make_routes=len(routes),actual_saved_replay_seconds=record['seconds'],
        static_decoders=27,new_subject_calls=0,new_compilers=0,new_guests=0),sort_keys=True))

if __name__=='__main__':main()
