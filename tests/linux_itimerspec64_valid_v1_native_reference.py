#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original-C builder and file-only saved verifier for itimerspec64_valid."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import linux_bcmp_v1_reference as common
import linux_itimerspec64_valid_v1_reference as original
import runtime_build_processes as processes
import linux_ucs2_v1_replay_audit as audit
SCHEMA='heptakernel.itimerspec64-valid-v1.native-original-C-reference.v1'
EXPORTS=original.EXPORTS
FLAGS=(*original.REQUIRED_FLAGS,'-Wall','-Wextra','-Werror','-ffreestanding','-fno-ident',
       '-fno-inline','-fno-semantic-interposition',
       '-frandom-seed=heptakernel-itimerspec64-valid-reference-v1','-Wl,-z,noexecstack',
       '-Wl,-soname,libheptakernel-itimerspec64-valid-reference-v1.so','-MD',
       '-Wl,-z,separate-code','-Wl,--rosegment')
TOOL_ROLES=common.TOOL_ROLES
SIGNALS=(signal.SIGINT,signal.SIGTERM)
require=common.require
identity=common.identity
mode=common.mode
save=common.save
strict=common.strict

def exact(left,right):
    return json.dumps(left,sort_keys=True,separators=(',',':'))==json.dumps(right,sort_keys=True,separators=(',',':'))

def tool_identity(path): return {**identity(path),'mode':mode(path)}

def source_paths():
    paths=set(common.source_paths())|set(original.source_paths(ROOT))
    paths.update((Path(__file__).resolve(),Path(audit.__file__).resolve(),Path(processes.__file__).resolve(),
                  ROOT/'tests/test_linux_itimerspec64_valid_v1_native_reference.py'))
    for path in paths:
        require(path.is_file() and path.resolve().is_relative_to(ROOT),'Missing native-reference source '+str(path))
    return sorted(paths)

def source_manifest():
    return {str(p.relative_to(ROOT)):{**identity(p),'mode':mode(p)} for p in source_paths()}

def c_signatures():
    signatures=original.c_signatures()
    require(exact(signatures,{'oracle_itimerspec64_valid':{
        'parameters':['readonly-itimerspec64-pointer'],'result':'bool'}}),
        'Genuine const-pointer and C bool signature changed')
    return signatures

def profile():
    return {'upstream_repository':original.LINUX_REPOSITORY,'upstream_commit':original.LINUX_COMMIT,
            'architecture':'GNU x86_64 LP64 little-endian','original_files':6,
            'original_source_bytes':22362,'original_regions':9,
            'original_region_bytes':799,'original_C_translation_unit_bytes':3572,
            'original_bool_bytes':1,'original_bool_alignment':1,
            'original_bool_type':'_Bool','original_result':'bool',
            'original_timespec64_bytes':16,'original_timespec64_alignment':8,
            'original_itimerspec64_bytes':32,'original_itimerspec64_alignment':8,
            'time64_t_type':'signed long long','nanoseconds_type':'signed long',
            'nanoseconds_comparison_type':'unsigned long (64 bits)',
            'physical_C_arguments':1,'original_argument':'const struct itimerspec64 *',
            'ctypes_parameters':['c_void_p'],'ctypes_result':'c_bool',
            'original_itimerspec64_fields':[
                ['it_interval.tv_sec',0,8,'signed long long'],
                ['it_interval.tv_nsec',8,8,'signed long'],
                ['it_value.tv_sec',16,8,'signed long long'],
                ['it_value.tv_nsec',24,8,'signed long']],
            'original_itimerspec64_padding':[],'original_C_writes':0,
            'normal_validation_only':True,'strict_or_settod_limit_applied':False,
            'all_zero_valid':True,'int64_max_seconds_valid':True,
            'retained_identity':'the actual original const struct itimerspec64 pointer and complete observed readonly owner; genuine C bool return',
            'compile_flags':list(FLAGS),'export_visibility':'hidden except oracle_itimerspec64_valid'}


def reference_source():
    unit=original.reference_source(ROOT)
    require(type(unit) is bytes and len(unit)==3572 and
            hashlib.sha256(unit).hexdigest()=='f9d586dc79c36406f2079803ffd208c9352bb2873d9637afe9be0602a3f3cf80' and
            hashlib.sha1(b'blob 3572\0'+unit).hexdigest()=='ffa7dbed61e83ed5d0fb966cf32e6881e9ebe8f0',
            'Complete pinned original itimerspec64_valid TU changed')
    return unit

def compile_argv(compiler,output,index):
    output=Path(output)
    return [str(compiler),*FLAGS,'-MF',str(output/f'reference-{index}.d'),'-MT','reference.so',
            '-o',str(output/f'reference-{index}.so'),str(output/'itimerspec64-valid-reference.c')]

def elf_identity(path):
    parsed=common.native.inspect_oracle_library(path,EXPORTS)
    text=parsed['sections']['.text']; entries={}
    for name in EXPORTS:
        symbol=parsed['symbols'][name]; start=symbol['value']-text['address']; length=symbol['size']
        require(0<=start<start+length<=len(text['data']),'Original wrapper outside complete ELF text')
        entries[name]={'address':symbol['value'],'bytes':length,
                       'sha256':hashlib.sha256(text['data'][start:start+length]).hexdigest()}
    return {'file':identity(path),'exports':entries,'text_bytes':len(text['data']),
            'text_sha256':hashlib.sha256(text['data']).hexdigest(),'undefined_symbols':[],
            'needed_libraries':[],'original_ELF_gate':'hia_primitives_native.inspect_oracle_library'}

def command(output,report,label,argv,*,compilation=False):
    audit.deny_subject_execution('original-C-driver-process')
    output=Path(output); out=output/(label+'.stdout'); err=output/(label+'.stderr')
    process_file=output/(label+'.process.json')
    require(not out.exists() and not err.exists() and not process_file.exists(),'Fresh compiler captures required')
    row={'label':label,'argv':list(argv),'cwd':str(output),'environment':report['environment'],
         'timeout_seconds':60,'start_new_session':True,'stdin':'DEVNULL','started':False,'popen_attempted':False,'pid':None,'compilation':compilation,
         'exit':None,'terminal_observed':False,'process_group_stopped':False,'error':None,
         'cleanup_events':[],'signal_events':[],'pending_signals_at_cutoff':[],
         'stdout':None,'stderr':None,'status':'PREPARING'}
    report['commands'].append(row); save(process_file,row); save(output/'report.json',report)
    process=None; failure=None; cleaning=False; installed={}; old_mask=None; start=time.monotonic_ns()
    def interrupted(number,frame):
        row['signal_events'].append({'signal':number,'phase':'cleanup' if cleaning else 'wait','monotonic_ns':time.monotonic_ns()})
    try:
        for number in SIGNALS:
            installed[number]=signal.getsignal(number); signal.signal(number,interrupted)
        with out.open('xb') as stdout,err.open('xb') as stderr:
            if row['signal_events']: raise InterruptedError('Cancelled before original-C driver launch')
            row['popen_attempted']=True; report['compiler_driver_process_attempts']+=1
            if compilation: report['original_c_compiler_attempts']+=1
            process=subprocess.Popen(argv,cwd=output,env=report['environment'],stdin=subprocess.DEVNULL,
                                     stdout=stdout,stderr=stderr,start_new_session=True)
            row.update(started=True,pid=process.pid,status='RUNNING')
            report['compiler_driver_processes_started']+=1
            save(process_file,row); save(output/'report.json',report)
            deadline=time.monotonic()+60
            while True:
                if row['signal_events']: raise InterruptedError('Original-C driver cancellation requested')
                if os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None: break
                if time.monotonic()>=deadline: raise subprocess.TimeoutExpired(argv,60)
                time.sleep(0.02)
    except BaseException as error:
        failure=error
    finally:
        cleaning=True
        for attempt in (1,2):
            try:
                stopped=processes.stop_process_group(process)
                row['cleanup_events'].append({'attempt':attempt,'stopped':stopped,'error':None})
                row['process_group_stopped']=stopped
                break
            except BaseException as cleanup_error:
                row['cleanup_events'].append({'attempt':attempt,'stopped':False,'error':repr(cleanup_error)})
                if failure is None: failure=cleanup_error
                if process is None or process.returncode is not None: break
        try:
            old_mask=signal.pthread_sigmask(signal.SIG_BLOCK,SIGNALS)
            row['pending_signals_at_cutoff']=sorted(set(signal.sigpending())&set(SIGNALS))
            if (row['signal_events'] or row['pending_signals_at_cutoff']) and failure is None:
                failure=InterruptedError('Original-C driver cancelled before terminal cutoff')
            row['exit']=None if process is None else process.returncode
            row['terminal_observed']=process is not None and type(process.returncode) is int
            row['error']=None if failure is None else repr(failure)
            row['elapsed_ns']=time.monotonic_ns()-start
            row['stdout']=identity(out) if out.is_file() else None
            row['stderr']=identity(err) if err.is_file() else None
            row['status']='PASS' if failure is None and row['exit']==0 and row['terminal_observed'] and row['process_group_stopped'] else 'FAIL'
            save(process_file,row); save(output/'report.json',report)
        finally:
            for number,handler in installed.items(): signal.signal(number,handler)
            if old_mask is not None: signal.pthread_sigmask(signal.SIG_SETMASK,old_mask)
    if failure is not None: raise failure
    require(row['status']=='PASS' and type(row['pid']) is int and row['pid']>0,'Original-C process failed: '+label)
    require(err.read_bytes()==b'','Original-C compiler emitted diagnostics: '+label)
    return out.read_bytes()

def build(output,*,cc='/usr/bin/gcc'):
    audit.deny_subject_execution('original-C-reference-build')
    output=Path(output).resolve()
    require(not output.exists() and not output.is_relative_to(ROOT),'Fresh external C-reference output required')
    source_check=original.verify_sources(ROOT); frozen=source_manifest(); unit=reference_source()
    output.mkdir(parents=True,mode=0o700); (output/'temporary').mkdir(mode=0o700)
    source=output/'itimerspec64-valid-reference.c'; source.write_bytes(unit)
    environment=common.environment(output); compiler=common.tool_path(cc,environment)
    for name,row in frozen.items():
        copied=output/'inputs'/name; copied.parent.mkdir(parents=True,exist_ok=True)
        copied.write_bytes((ROOT/name).read_bytes()); copied.chmod(row['mode'])
    report={'schema':SCHEMA,'status':'BUILDING','output':str(output),'commands':[],
            'source_inputs':frozen,'source_check':source_check,'source':identity(source),
            'environment':environment,'compiler':tool_identity(compiler),'toolchain':{},
            'exports':list(EXPORTS),'signatures':c_signatures(),'configuration':profile(),
            'compiler_driver_process_attempts':0,'compiler_driver_processes_started':0,
            'original_c_compiler_attempts':0,'original_c_compilations':0,
            'original_c_calls':0,'hia_calls':0,'library_loads':0,'guest_executions':0,
            'actual_C_dependency_gate_passed':False,'actual_ELF_gate_passed':False,
            'default_runtime_adopted':False,'full_linux_acceptance':'HOLD'}
    save(output/'report.json',report)
    try:
        version=command(output,report,'compiler-version',[str(compiler),'--version'])
        require(b'gcc' in version.lower() or b'free software foundation' in version.lower(),'GNU C compiler required')
        for role in TOOL_ROLES:
            spelling=command(output,report,'locate-'+role,[str(compiler),'-print-prog-name='+role]).decode().strip()
            report['toolchain'][role]=tool_identity(common.tool_path(spelling,environment))
        libraries=[]; dependencies=[]
        for index in (1,2):
            command(output,report,'compile-'+str(index),compile_argv(compiler,output,index),compilation=True)
            report['original_c_compilations']+=1
            dependencies.append(common.dependency_binding(output/f'reference-{index}.d',source,output))
            libraries.append(elf_identity(output/f'reference-{index}.so'))
        require(Path(libraries[0]['file']['path']).read_bytes()==Path(libraries[1]['file']['path']).read_bytes(),'Two original-C output bytes differ')
        report.update(libraries=libraries,library=libraries[0]['file'],dependencies=dependencies,
                      actual_C_dependency_gate_passed=True,actual_ELF_gate_passed=True)
        report.update(output_files=common.artifacts(output),status='BUILT')
        save(output/'report.json',report); verify(output/'report.json')
        return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error)); save(output/'report.json',report)
        raise

def verify(report_path):
    """Saved complete file/ELF readback; no process, decoder, load or target."""
    report_path=Path(report_path).resolve(strict=True); report=strict(report_path.read_bytes())
    require(report.get('schema')==SCHEMA and report.get('status')=='BUILT','Incomplete itimerspec64-valid C reference')
    output=Path(report['output'])
    require(report_path==output/'report.json','C reference report location differs')
    require(exact(report['source_check'],original.verify_sources(ROOT)),'Frozen original source check differs')
    require(exact(report['source_inputs'],source_manifest()),'Complete reference source closure changed')
    for name,row in report['source_inputs'].items():
        live=ROOT/name; copy=output/'inputs'/name
        require(copy.read_bytes()==live.read_bytes() and mode(copy)==mode(live)==row['mode'],'Source snapshot or mode changed: '+name)
    source=output/'itimerspec64-valid-reference.c'
    require(source.read_bytes()==reference_source() and exact(report['source'],identity(source)),'Original exact TU changed')
    require(exact(report['configuration'],profile()) and exact(report['signatures'],c_signatures()) and
            exact(report['exports'],list(EXPORTS)),'Original ABI or required compiler flags changed')
    require(exact(report['environment'],common.environment(output)),'Controlled compiler environment changed')
    require(exact(report['compiler'],tool_identity(report['compiler']['path'])),'Original compiler identity/mode changed')
    require(set(report['toolchain'])==set(TOOL_ROLES),'Incomplete original compiler helper inventory')
    for role,row in report['toolchain'].items():
        require(exact(row,tool_identity(row['path'])),'Compiler helper changed: '+role)
        spelling=(output/('locate-'+role+'.stdout')).read_text().strip()
        require(exact(row,tool_identity(common.tool_path(spelling,report['environment']))),'Actually located helper differs')
    compiler=report['compiler']['path']
    expected=[('compiler-version',[compiler,'--version'],False)]
    expected += [('locate-'+role,[compiler,'-print-prog-name='+role],False) for role in TOOL_ROLES]
    expected += [('compile-'+str(i),compile_argv(compiler,output,i),True) for i in (1,2)]
    require(len(report['commands'])==len(expected)==7,'Wrong complete compiler process inventory')
    for row,(label,argv,compilation) in zip(report['commands'],expected,strict=True):
        require(row['label']==label and exact(row['argv'],argv) and row['compilation'] is compilation,'Compiler command changed')
        require(row['cwd']==str(output) and exact(row['environment'],report['environment']) and
                type(row['timeout_seconds']) is int and row['timeout_seconds']==60 and
                row['start_new_session'] is True and row['stdin']=='DEVNULL','Compiler process policy changed')
        require(row['started'] is True and row['popen_attempted'] is True and type(row['pid']) is int and row['pid']>0,
                'Compiler process lacks an actual positive PID')
        require(row['status']=='PASS' and type(row['exit']) is int and row['exit']==0 and
                row['terminal_observed'] is True and row['process_group_stopped'] is True and row['error'] is None,
                'Compiler process did not complete cleanly')
        require(exact(row['cleanup_events'],[{'attempt':1,'stopped':True,'error':None}]) and
                exact(row['signal_events'],[]) and exact(row['pending_signals_at_cutoff'],[]) and
                type(row['elapsed_ns']) is int and row['elapsed_ns']>=0,'Compiler cleanup or cancellation record differs')
        require(exact(strict((output/(label+'.process.json')).read_bytes()),row),'Independent process receipt changed')
        for stream in ('stdout','stderr'):
            require(exact(row[stream],identity(output/(label+'.'+stream))),'Complete compiler capture changed')
        require((output/(label+'.stderr')).read_bytes()==b'','Compiler diagnostics changed')
    version=(output/'compiler-version.stdout').read_bytes().lower()
    require(b'gcc' in version or b'free software foundation' in version,'GNU compiler provenance missing')
    dependencies=[common.dependency_binding(output/f'reference-{i}.d',source,output) for i in (1,2)]
    require(exact(report['dependencies'],dependencies),'Actual dependency sets changed')
    libraries=[elf_identity(output/f'reference-{i}.so') for i in (1,2)]
    require(exact(report['libraries'],libraries) and exact(report['library'],libraries[0]['file']),'Original compiled ELF evidence changed')
    require(Path(libraries[0]['file']['path']).read_bytes()==Path(libraries[1]['file']['path']).read_bytes(),'Two full C outputs differ')
    for key,wanted in (('original_c_compiler_attempts',2),('original_c_compilations',2),
                       ('compiler_driver_process_attempts',7),('compiler_driver_processes_started',7),
                       ('original_c_calls',0),('hia_calls',0),('library_loads',0),('guest_executions',0)):
        require(type(report[key]) is int and report[key]==wanted,'Reference scope/count differs: '+key)
    require(report['actual_C_dependency_gate_passed'] is True and report['actual_ELF_gate_passed'] is True,'Missing actual dependency/ELF gates')
    require(report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD','Reference scope changed')
    require(exact(report['output_files'],common.artifacts(output)),'Complete output file inventory changed')
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--output',type=Path); choice.add_argument('--verify-only',type=Path)
    parser.add_argument('--cc',default='/usr/bin/gcc'); args=parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'Use -I -S -B Python')
    result=verify(args.verify_only) if args.verify_only else build(args.output,cc=args.cc)
    print(json.dumps({'status':result['status'],'library':result['library'],'C_compilations':result['original_c_compilations'],
                      'driver_processes':result['compiler_driver_processes_started'],'C_calls':0,'HIA_calls':0,'loads':0},sort_keys=True))

if __name__=='__main__': main()
