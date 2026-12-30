#!/usr/bin/env python3
"""Check CRC16 Make routes and replay its complete original campaign."""
from pathlib import Path
import argparse,hashlib,json,os,re,shlex,subprocess,sys,time
ROOT=Path('/tmp/heptakernel-0095-review')
OUTPUT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from runtime_build_processes import wait_without_reaping,stop_process_group

def identity(path):
    data=path.read_bytes()
    return dict(path=str(path),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original-report',type=Path,required=True)
    parser.add_argument('--work',type=Path,required=True);args=parser.parse_args()
    root_review=json.loads((ROOT/'validation/native-linux-crc16-v1-20261230/root-review.json').read_text())
    qualified=json.loads((ROOT/'validation/native-linux-crc16-v1-20261230/receipt.json').read_text())
    assert root_review['status']=='PASS' and qualified['status']=='NATIVE_AND_AUDITED_REPLAY_PASS'
    expected=dict(retained_hia_calls=qualified['hia_attempts'],retained_original_C_calls=qualified['original_c_attempts'],
                  retained_replay_static_decoders=qualified['replay_execution_audit']['static_decoder_subprocess_attempts'])
    assert expected==dict(retained_hia_calls=4915,retained_original_C_calls=4534,retained_replay_static_decoders=30)
    env=dict(os.environ,LC_ALL='C',LANG='C');routes=[]
    root_make_before=identity(ROOT/'Makefile')
    default_matches=re.findall(r'^all: (production-kernel(?:-v2)?)$',(ROOT/'Makefile').read_text(),re.M)
    assert len(default_matches)==1
    default_target=default_matches[0]; default_objects=104 if default_target.endswith('-v2') else 102
    components=['crc8-v1','crc16-v1']
    for fragment in (False,True):
        prefix=['make','--no-print-directory','-n']
        if fragment:prefix+=['-f','tools/linux_crc_native_v1.mk']
        for component in components:
            stem=component.replace('-','_');script='tests/test_linux_'+stem+'_native.py'
            argv=prefix+['qualify-linux-'+component,'HIA_CRC_CORE_COMPILER=/qualified path/core',
                         'HIA_CRC_DISJOINT_DIR=/qualified path/disjoint','HIA_CRC_NATIVE_WORK=/fresh path/work']
            result=subprocess.run(argv,cwd=ROOT,env=env,capture_output=True,text=True,timeout=30,check=True)
            assert result.stderr==''
            lines=[shlex.split(line) for line in result.stdout.splitlines()]
            assert len(lines)==8 and lines[:2]==[['mkdir','-p','/fresh path/work'],['mkdir','/fresh path/work/'+component]]
            reference='tests/test_linux_'+stem+'_reference.py'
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
            argv=prefix+['replay-linux-'+component,'HIA_CRC_REPLAY_REPORT=/original path/native/report.json',
                         'HIA_CRC_REPLAY_WORK=/fresh path/replay']
            result=subprocess.run(argv,cwd=ROOT,env=env,capture_output=True,text=True,timeout=30,check=True)
            assert result.stderr==''
            lines=[shlex.split(line) for line in result.stdout.splitlines()]
            assert lines==[['/usr/bin/python3','-I','-S','-B',script,'--replay',
                '/original path/native/report.json','--output','/fresh path/replay/'+component]]
            routes.append(dict(fragment=fragment,target='replay-linux-'+component,argv=argv,commands=lines))
    expected_commands=[]
    for component in components:
        stem=component.replace('-','_');base='/fresh path/work/'+component;script='tests/test_linux_'+stem+'_native.py'
        expected_commands.extend([['mkdir','-p','/fresh path/work'],['mkdir',base]])
        expected_commands.extend([['/usr/bin/python3','-I','-S','-B',path] for path in
            ('tools/author_linux_'+stem+'.py','tests/test_linux_'+stem+'_cases.py','tests/test_linux_'+stem+'_reference.py')])
        expected_commands.extend([['/usr/bin/python3','-I','-S','-B',script,*arguments] for arguments in
            (['--build','--core-compiler','/qualified path/core','--disjoint-compiler-dir','/qualified path/disjoint','--output',base+'/build'],
             ['--run',base+'/build/report.json','--output',base+'/native'],
             ['--replay',base+'/native/report.json','--output',base+'/replay'])])
    combined_routes=[]
    for fragment in (False,True):
        combined_argv=['make','--no-print-directory','-n']
        if fragment: combined_argv+=['-f','tools/linux_crc_native_v1.mk']
        combined_argv+=['qualify-linux-crc-v1','HIA_CRC_CORE_COMPILER=/qualified path/core',
            'HIA_CRC_DISJOINT_DIR=/qualified path/disjoint','HIA_CRC_NATIVE_WORK=/fresh path/work']
        combined=subprocess.run(combined_argv,cwd=ROOT,env=env,capture_output=True,text=True,timeout=30,check=True)
        assert combined.stderr==''
        combined_commands=[shlex.split(line) for line in combined.stdout.splitlines()]
        assert combined_commands==expected_commands and len(combined_commands)==16
        combined_routes.append(dict(fragment=fragment,argv=combined_argv,commands=combined_commands,components=2))
    original=args.original_report.resolve(strict=True);before=identity(original)
    work=args.work.resolve();assert not work.exists() and not work.is_relative_to(ROOT);work.mkdir(parents=True)
    argv=['make','--no-print-directory','replay-linux-crc16-v1',
          'HIA_CRC_REPLAY_REPORT='+str(original),'HIA_CRC_REPLAY_WORK='+str(work/'replay')]
    (OUTPUT/'make-replay.command.json').write_text(json.dumps(dict(argv=argv,cwd=str(ROOT),locale='C'),sort_keys=True,indent=2)+'\n')
    process=None;started=time.monotonic();error=None
    with (OUTPUT/'make-replay.stdout').open('wb') as stdout,(OUTPUT/'make-replay.stderr').open('wb') as stderr:
        try:
            process=subprocess.Popen(argv,cwd=ROOT,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
            wait_without_reaping(process,600)
        except BaseException as exc:
            error=repr(exc);raise
        finally:
            cleanup=stop_process_group(process)
            record=dict(argv=argv,cwd=str(ROOT),seconds=time.monotonic()-started,error=error,
                returncode=process.returncode if process else None,owned_process_group_cleaned=cleanup)
            (OUTPUT/'make-replay.process.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    assert process.returncode==0 and (OUTPUT/'make-replay.stderr').stat().st_size==0
    assert identity(original)==before
    report_path=work/'replay/crc16-v1/report.json';report=json.loads(report_path.read_text());audit=report['execution_audit']
    assert report['status']=='PASS' and report['replayed_hia_calls']==expected['retained_hia_calls'] and report['replayed_original_c_calls']==expected['retained_original_C_calls']
    assert audit['rejected_attempts']==0 and len(audit['static_decoder_events'])==expected['retained_replay_static_decoders']
    assert all(audit[k]==0 for k in ['new_ctypes_library_loads','new_subject_compiler_processes','new_subject_entry_calls'])
    assert all(report[k]==0 for k in ['new_compilers','new_guests','new_library_loads','new_original_c_calls','new_subject_calls'])
    for name in ('report.json','execution-audit.jsonl'):
        source=report_path.parent/name;(OUTPUT/('make-replay-'+name)).write_bytes(source.read_bytes())
    assert identity(ROOT/'Makefile')==root_make_before
    result=dict(schema='heptakernel.crc16-make-route-review.v1',status='PASS',routes=routes,
        actual_make_saved_replay=record,combined_qualification_routes=combined_routes,original_native_report=before,saved_report=identity(report_path),
        new_subject_calls=0,new_compilers=0,new_library_loads=0,new_guests=0,static_decoder_processes=expected['retained_replay_static_decoders'],
        default_target=default_target,default_runtime_objects=default_objects,full_linux_acceptance='HOLD',
        source_files={str(path.relative_to(ROOT)):identity(path) for path in
            [ROOT/'Makefile',ROOT/'tools/linux_crc_native_v1.mk',ROOT/'docs/native-linux-crc-make-v1.md',ROOT/'README.md',ROOT/'compatibility/coverage.json',Path(__file__).resolve()]})
    (OUTPUT/'entry-review.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',actual_make_routes=len(routes),actual_saved_replay_seconds=record['seconds'],
        static_decoders=expected['retained_replay_static_decoders'],new_subject_calls=0,new_compilers=0,new_guests=0),sort_keys=True))

if __name__=='__main__':main()
