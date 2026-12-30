#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""First original-C CCITT/ITU-T reference campaign; no target execution."""
from __future__ import annotations
import argparse,base64,ctypes,datetime,hashlib,importlib,importlib.util,json,os
from pathlib import Path
import signal,stat,subprocess,sys,time,traceback,unittest

ROOT=Path(__file__).resolve().parents[1]
BASE='f2256ce49e5ce26c85b1a88842f9da2c26e38168'
BRANCH='hia/crc-ccitt-itu-c-reference-v1-r1'
REPOSITORY='TrillionniumFoundation/HeptaKernel'
CONTROLLER='tools/run_linux_crc_ccitt_itu_c_reference_ci_v1.py'
WORKFLOW='.github/workflows/c-reference-linux-crc-ccitt-itu-v1.yml'
MANIFEST='compatibility/ci-linux-crc-ccitt-itu-v1-c-reference-inputs.json'
REFERENCE='tests/linux_crc_ccitt_itu_v1_reference.py'
TESTS='tests/test_linux_crc_ccitt_itu_v1_reference.py'
PHASES=('discover','provenance','build','verify')
LIMIT_FILES=1024
LIMIT_BYTES=16*1024*1024
CHUNK_BYTES=4096
SCHEMA='heptakernel.ccitt-itu-first-c-reference-ci.v1'
SUCCESS='C_REFERENCE_BUILT_AND_FILE_VERIFIED'
INPUT_MANIFEST_BYTES=23097
INPUT_MANIFEST_SHA='3e62af813a19f6c44abc592707c54dd8194dc3685e0120b0ac34feaf6d67612b'

def require(value,message):
    if not value:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def blob_sha(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()

def strict(data):
    def pairs(rows):
        result={}
        for key,value in rows:
            require(key not in result,'Duplicate JSON key: '+key)
            result[key]=value
        return result
    return json.loads(data,object_pairs_hook=pairs)

def identity(path):
    path=Path(path);info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and not path.is_symlink(),'Not a direct regular file: '+str(path))
    data=path.read_bytes()
    return dict(bytes=len(data),sha256=sha(data),git_blob_sha=blob_sha(data),mode=stat.S_IMODE(info.st_mode))

def write_json(path,value):
    path=Path(path)
    with path.open('w',encoding='utf-8') as stream:
        json.dump(value,stream,sort_keys=True,indent=2)
        stream.write('\n')

def read_json(path):
    return strict(Path(path).read_bytes())

def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def canonical_path(name):
    require(type(name) is str and name,'Invalid input path type')
    relative=Path(name)
    require(not relative.is_absolute() and '..' not in relative.parts and relative.as_posix()==name,
            'Invalid input path')
    return relative

def frozen_inputs(root,manifest):
    root=Path(root).resolve(strict=True);rows={}
    for name,expected in manifest['reference_inputs'].items():
        relative=canonical_path(name);path=root/relative
        require(path.resolve(strict=True)==path,'Indirect input path: '+name)
        item=identity(path)
        require(item=={key:expected[key] for key in ('bytes','sha256','git_blob_sha','mode')},
                'Fixed input differs: '+name)
        rows[name]=item
    require(len(rows)==66 and sum(row['bytes'] for row in rows.values())==530289,
            'Reference input inventory differs')
    return rows

def copy_new(source,destination,expected):
    source=Path(source);destination=Path(destination)
    require(identity(source)==expected,'Input changed before copy: '+str(source))
    destination.parent.mkdir(parents=True,exist_ok=True)
    with destination.open('xb') as stream:
        stream.write(source.read_bytes())
    destination.chmod(expected['mode'])
    require(identity(destination)==expected and identity(source)==expected,'Input changed while copying')

def verify_inputs(root,expected):
    observed={}
    for name in expected:
        path=Path(root)/canonical_path(name)
        require(path.resolve(strict=True)==path,'Indirect frozen input path')
        observed[name]=identity(path)
    require(observed==expected,'Frozen input bytes or modes changed')
    return observed

class ReferenceAudit:
    """Audit process and ctypes entry boundaries; not an OS sandbox."""
    def __init__(self,phase,output):
        self.phase=phase;self.output=Path(output);self.expected=[]
        self.active=True;self.events=[];self.denied=[]
        self.started=utc();self.completed=False
    def plan(self,reference,campaign):
        target=Path(campaign)/'reference-build'
        environment=reference.common.environment(target)
        compiler=str(reference.common.tool_path('/usr/bin/gcc',environment))
        commands=[[compiler,'--version']]
        commands.extend([compiler,'-print-prog-name='+role] for role in reference.common.TOOL_ROLES)
        commands.extend(reference.compile_argv(compiler,target,index) for index in (1,2))
        require(len(commands)==7,'Unexpected original C driver plan')
        self.expected=[dict(argv=command,cwd=str(target),environment=environment) for command in commands]
        self.compiler=compiler
    def persist(self):
        write_json(self.output/'audit.json',self.receipt())
    def receipt(self):
        return dict(schema='heptakernel.ccitt-itu-c-reference-process-audit.v1',phase=self.phase,
            active=self.active,scope_completed=self.completed,started_utc=self.started,
            admitted_process_attempts=len(self.events),rejected_attempts=len(self.denied),
            admitted=self.events,rejected=self.denied,expected_process_attempts=7 if self.phase=='build' else 0,
            target_library_loads_admitted=0,ctypes_symbol_lookups_admitted=0,ctypes_target_calls_admitted=0,
            source_VM_calls=0,HIA_compiler_calls=0,HIA_target_calls=0,original_C_target_calls=0,
            standard_library_ctypes_initialized_before_audit=True,
            scope='ctypes stdlib bootstrap precedes the guard; later foreign loads/lookups/calls and nonplanned processes are refused')
    def deny(self,event,description):
        self.denied.append(dict(event=event,description=description,at_utc=utc()))
        self.persist()
        raise RuntimeError('Reference audit refused '+event)
    def __call__(self,event,args):
        if not self.active:
            return
        if event=='subprocess.Popen':
            executable,argv,cwd,environment=args;index=len(self.events)
            if self.phase!='build' or index>=len(self.expected):
                self.deny(event,'No admitted subprocess at this boundary')
            expected=self.expected[index]
            if (type(argv) not in (list,tuple) or any(type(x) is not str for x in argv) or
                list(argv)!=expected['argv'] or str(cwd)!=expected['cwd'] or
                environment!=expected['environment'] or
                str(Path(executable).resolve(strict=True))!=self.compiler):
                self.deny(event,'argv/cwd/environment/executable differs from exact C driver plan')
            self.events.append(dict(index=index,executable=str(executable),argv=list(argv),
                                    cwd=str(cwd),environment=environment,at_utc=utc()))
            self.persist()
        elif event in ('ctypes.dlopen','ctypes.dlsym','ctypes.dlsym/handle',
                       'ctypes.call_function','ctypes.set_exception'):
            self.deny(event,'No foreign library load, symbol lookup or function entry is admitted')
        elif event in ('os.system','os.posix_spawn','os.posix_spawnp','os.fork','os.forkpty',
                       'os.exec','os.execve','os.spawn','os.startfile'):
            self.deny(event,'No alternate process-launch route is admitted')
    def finish(self,success):
        self.completed=bool(success);self.active=False;self.persist()

class CampaignInterrupted(BaseException):
    pass

def install_interrupts():
    def interrupted(number,frame):
        raise CampaignInterrupted('Worker interrupted by signal '+str(number))
    signal.signal(signal.SIGTERM,interrupted)
    signal.signal(signal.SIGINT,interrupted)

def observe_compiler_processes(output):
    """Keep original Popen behavior and actual PID/terminal evidence."""
    original=subprocess.Popen;rows=[];children=[];output=Path(output)
    def persist():
        write_json(output/'compiler-processes.json',dict(
            schema='heptakernel.ccitt-itu-reference-compiler-processes.v1',processes=rows))
    class ObservedPopen(original):
        def __init__(self,*args,**kwargs):
            row=dict(index=len(rows),argv=list(args[0]),started_utc=utc(),
                     started_monotonic_ns=time.monotonic_ns(),process_started=False,
                     pid=None,returncode=None,terminal_observed=False)
            self.observation=row;rows.append(row);persist()
            try:
                super().__init__(*args,**kwargs)
                row.update(pid=self.pid,process_started=True);children.append(self);persist()
            except BaseException as error:
                row.update(error=repr(error),ended_utc=utc());persist()
                raise
        def wait(self,*args,**kwargs):
            value=super().wait(*args,**kwargs)
            self.observation.update(returncode=value,terminal_observed=True,
                ended_utc=utc(),duration_monotonic_ns=time.monotonic_ns()-self.observation['started_monotonic_ns'])
            persist()
            return value
    subprocess.Popen=ObservedPopen
    persist()
    return original,children,rows,persist

def actual_source_paths(reference,root,expected):
    paths=reference.source_paths();names=[]
    for path in paths:
        path=Path(path)
        require(path.resolve(strict=True)==path and path.is_relative_to(root),'Indirect discovered input')
        names.append(path.relative_to(root).as_posix())
    require(names==sorted(set(names)) and names==sorted(expected),'Actual source_paths differs from fixed full-tree inventory')
    return verify_inputs(root,expected)

def worker(args):
    root=args.repository_root.resolve(strict=True);campaign=args.campaign_output.resolve(strict=True)
    phase=args.worker;out=args.phase_output
    require(phase in PHASES and out==campaign/'phases'/phase,'Worker path or phase differs')
    out.mkdir(mode=0o700);install_interrupts()
    manifest=read_json(campaign/'orchestration/inputs.json')
    expected=read_json(campaign/'frozen-inputs.json')
    require(frozen_inputs(root,manifest)==expected,'Worker frozen input identity differs')
    attempt=read_json(campaign/'campaign.json')['phase_invocations_attempted'][phase]
    require(type(attempt) is int and attempt==1,'Worker phase is not its first invocation')
    report=dict(schema='heptakernel.ccitt-itu-c-reference-worker.v1',phase=phase,status='RUNNING',
        repository_root=str(root),campaign_output=str(campaign),started_utc=utc(),
        original_C_target_calls=0,HIA_target_calls=0,HIA_compiler_calls=0,source_VM_calls=0,
        target_library_loads=0,guest_executions=0,internal_build_file_verifications=0,
        independent_file_verifications=0,provenance_suite_invocations=0,reference_build_invocations=0)
    write_json(out/'report.json',report)
    audit=ReferenceAudit(phase,out);audit.persist();sys.addaudithook(audit)
    original_popen=None;children=[];process_rows=[];persist_processes=None;reference=None
    began=time.monotonic_ns();success=False
    try:
        sys.path[:0]=[str(root/'tests'),str(root/'tools')]
        reference=importlib.import_module('linux_crc_ccitt_itu_v1_reference')
        require(Path(reference.__file__).resolve()==root/REFERENCE,'Unexpected reference import')
        report['source_inputs_before']=actual_source_paths(reference,root,expected)
        if phase=='discover':
            report['discovered_source_paths']=sorted(report['source_inputs_before'])
            report['discovery_scope']='Full checkout before any reduced workspace is created'
        elif phase=='provenance':
            module=importlib.import_module('test_linux_crc_ccitt_itu_v1_reference')
            require(Path(module.__file__).resolve()==root/TESTS,'Unexpected provenance test import')
            suite=unittest.defaultTestLoader.loadTestsFromModule(module)
            def flatten(item):
                if isinstance(item,unittest.TestSuite):
                    return [name for child in item for name in flatten(child)]
                return [item.id()]
            ids=flatten(suite)
            require(ids==manifest['provenance_test_ids'] and len(ids)==17,'Unexpected provenance suite')
            results=[];report['tests']=results
            class Result(unittest.TextTestResult):
                def startTest(self,test):
                    super().startTest(test)
                    results.append(dict(id=test.id(),status='RUNNING',started_utc=utc(),
                                        started_monotonic_ns=time.monotonic_ns()))
                def addSuccess(self,test):
                    super().addSuccess(test);results[-1]['status']='SUCCESS'
                def addError(self,test,error):
                    super().addError(test,error);results[-1].update(status='ERROR',traceback=self._exc_info_to_string(error,test))
                def addFailure(self,test,error):
                    super().addFailure(test,error);results[-1].update(status='FAILURE',traceback=self._exc_info_to_string(error,test))
                def addSkip(self,test,reason):
                    super().addSkip(test,reason);results[-1].update(status='SKIP',reason=reason)
                def addExpectedFailure(self,test,error):
                    super().addExpectedFailure(test,error);results[-1]['status']='EXPECTED_FAILURE'
                def addUnexpectedSuccess(self,test):
                    super().addUnexpectedSuccess(test);results[-1]['status']='UNEXPECTED_SUCCESS'
                def stopTest(self,test):
                    results[-1].update(ended_utc=utc(),duration_monotonic_ns=time.monotonic_ns()-results[-1]['started_monotonic_ns'])
                    write_json(out/'unittest-results.json',dict(test_ids=ids,tests=results))
                    super().stopTest(test)
            report['provenance_suite_invocations']=1
            result=unittest.TextTestRunner(stream=sys.stderr,verbosity=2,resultclass=Result).run(suite)
            report['unittest']=dict(testsRun=result.testsRun,failures=len(result.failures),errors=len(result.errors),
                skipped=len(result.skipped),expectedFailures=len(result.expectedFailures),
                unexpectedSuccesses=len(result.unexpectedSuccesses))
            require(result.testsRun==17 and len(results)==17 and all(row['status']=='SUCCESS' for row in results) and
                    result.wasSuccessful() and not result.skipped and not result.expectedFailures,
                    'Original-C provenance suite did not fully pass')
        elif phase=='build':
            audit.plan(reference,campaign)
            original_popen,children,process_rows,persist_processes=observe_compiler_processes(out)
            report['reference_build_invocations']=1;report['reference_build_returns']=0
            original_verify=reference.verify
            def observe_internal_verify(path):
                report['internal_build_file_verifications']+=1
                require(report['internal_build_file_verifications']==1 and
                        Path(path)==campaign/'reference-build/report.json','Unexpected internal build verification')
                write_json(out/'report.json',report)
                return original_verify(path)
            reference.verify=observe_internal_verify
            write_json(out/'report.json',report)
            try:
                built=reference.build(campaign/'reference-build',cc='/usr/bin/gcc')
            finally:
                reference.verify=original_verify
            report['reference_build_returns']=1
            require(built['status']=='BUILT' and built['original_c_compiler_attempts']==2 and
                    built['original_c_compilations']==2 and built['compiler_driver_processes_started']==7 and
                    report['internal_build_file_verifications']==1,'Original C build counters differ')
            require(len(process_rows)==7 and all(row['process_started'] and row['terminal_observed'] and
                    row['returncode']==0 for row in process_rows),'C compiler process observations differ')
            report['reference_report']=identity(campaign/'reference-build/report.json')
            report['compiler_processes']=process_rows
        else:
            before=identity(campaign/'reference-build/report.json')
            report['independent_file_verifications']=1
            verified=reference.verify(campaign/'reference-build/report.json')
            require(verified['status']=='BUILT' and before==identity(campaign/'reference-build/report.json'),
                    'File-only verification changed its saved report')
            report['verified_report']=before
            report['independent_verify_receipt']=dict(status='FILE_ONLY_VERIFY_PASS',
                original_c_compilations_observed=verified['original_c_compilations'],
                original_driver_processes_observed=verified['compiler_driver_processes_started'],
                new_processes=0,new_compilers=0,new_library_loads=0,new_target_calls=0,
                decoder_processes=0,report_before=before,report_after=identity(campaign/'reference-build/report.json'))
        report['source_inputs_after']=actual_source_paths(reference,root,expected)
        require(report['source_inputs_after']==report['source_inputs_before']==expected,'Source inputs changed in phase')
        require(not audit.denied and len(audit.events)==(7 if phase=='build' else 0),'Audit totals differ')
        report['status']='PASS';success=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        (out/'traceback.txt').write_text(report['traceback'],encoding='utf-8')
    finally:
        cleanup=[]
        for child in children:
            if child.returncode is None:
                try:
                    stopped=reference.common.processes.stop_process_group(child)
                    cleanup.append(dict(pid=child.pid,stopped=stopped,returncode=child.returncode))
                except BaseException as error:
                    cleanup.append(dict(pid=child.pid,error=repr(error)))
                    success=False;report['status']='FAIL'
        if original_popen is not None:
            subprocess.Popen=original_popen
        if persist_processes is not None:
            persist_processes()
        report['compiler_cleanup']=cleanup
        try:
            report['source_inputs_final']=verify_inputs(root,expected)
        except BaseException as error:
            success=False;report.update(status='FAIL',final_source_error=repr(error))
        audit.finish(success)
        report['audit']=audit.receipt();report['ended_utc']=utc()
        report['duration_monotonic_ns']=time.monotonic_ns()-began
        write_json(out/'report.json',report)
    print(json.dumps(dict(status=report['status'],phase=phase,
        report=identity(out/'report.json')),sort_keys=True),flush=True)
    return 0 if report['status']=='PASS' else 1

def run_child(out,report,phase,root,timeout):
    command=[sys.executable,'-I','-S','-B',str(out/'orchestration/controller.py'),
        '--worker',phase,'--repository-root',str(root),'--campaign-output',str(out),
        '--phase-output',str(out/'phases'/phase)]
    environment=dict(LANG='C',LC_ALL='C',PATH='/usr/bin:/bin',TMPDIR=str(out/'temporary'))
    row=dict(label=phase,argv=command,cwd=str(root),environment=environment,timeout_seconds=timeout,
        status='RUNNING',process_started=False,pid=None,returncode=None,terminal_observed=False,
        started_utc=utc(),cleanup_events=[],cleanup_errors=[])
    report['commands'].append(row);write_json(out/'campaign.json',report)
    start=time.monotonic_ns();process=None
    stdout_path=out/'commands'/(phase+'.stdout');stderr_path=out/'commands'/(phase+'.stderr')
    def first_error(error):
        if 'error' not in row:
            row['error']=repr(error)
    def stop_and_reap():
        if process is None:
            return
        try:
            if process.poll() is None:
                os.killpg(process.pid,signal.SIGTERM)
                row['cleanup_events'].append('SIGTERM sent to the owned worker group')
        except ProcessLookupError:
            row['cleanup_events'].append('Owned worker group already absent')
        except BaseException as error:
            row['cleanup_errors'].append(dict(operation='TERM',error=repr(error)))
        try:
            process.wait(timeout=45)
            row['cleanup_events'].append('Owned worker reaped after bounded graceful cleanup')
            return
        except subprocess.TimeoutExpired:
            row['cleanup_events'].append('45-second graceful cleanup expired')
        except BaseException as error:
            row['cleanup_errors'].append(dict(operation='graceful_wait',error=repr(error)))
        try:
            if process.poll() is None:
                os.killpg(process.pid,signal.SIGKILL)
                row['cleanup_events'].append('SIGKILL sent to the owned worker group')
        except ProcessLookupError:
            row['cleanup_events'].append('Owned worker group already absent')
        except BaseException as error:
            row['cleanup_errors'].append(dict(operation='KILL',error=repr(error)))
        try:
            process.wait(timeout=10);row['cleanup_events'].append('Owned worker reaped after bounded forced cleanup')
        except BaseException as error:
            row['cleanup_errors'].append(dict(operation='forced_wait',error=repr(error)))
    try:
        with stdout_path.open('xb',buffering=0) as stdout,stderr_path.open('xb',buffering=0) as stderr:
            try:
                process=subprocess.Popen(command,cwd=root,env=environment,stdout=stdout,stderr=stderr,
                                         start_new_session=True)
                row.update(process_started=True,pid=process.pid);write_json(out/'campaign.json',report)
                process.wait(timeout=timeout);row.update(returncode=process.returncode,status='COMPLETED')
            except subprocess.TimeoutExpired as error:
                first_error(error);row['status']='TIMEOUT';stop_and_reap()
            except BaseException as error:
                first_error(error);row['status']='FAILED_TO_START_OR_INTERRUPTED';stop_and_reap()
    except BaseException as error:
        first_error(error);row['status']='RAW_OUTPUT_OR_CLEANUP_FAILURE';stop_and_reap()
    finally:
        row['returncode']=None if process is None else process.poll()
        row['terminal_observed']=process is not None and row['returncode'] is not None
        row['ended_utc']=utc();row['duration_monotonic_ns']=time.monotonic_ns()-start
        row['stdout']=identity(stdout_path) if stdout_path.is_file() else None
        row['stderr']=identity(stderr_path) if stderr_path.is_file() else None
        write_json(out/'campaign.json',report)
    require(row['status']=='COMPLETED' and row['returncode']==0 and row['terminal_observed'] and
            not row['cleanup_errors'],phase+' did not complete successfully')
    phase_report=read_json(out/'phases'/phase/'report.json')
    require(phase_report['status']=='PASS' and phase_report['phase']==phase,'Incomplete worker report')
    require(phase_report['audit']['scope_completed'] is True and phase_report['audit']['active'] is False and
            phase_report['audit']['rejected_attempts']==0,'Worker audit did not complete')
    return phase_report

def capsule_file(path,root):
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and not path.is_symlink(),'Capsule member is not a regular file')
    require(before.st_size<=LIMIT_BYTES,'A complete evidence file exceeds the capsule limit')
    with path.open('rb') as stream:
        opened=os.fstat(stream.fileno())
        data=stream.read(LIMIT_BYTES+1)
        completed=os.fstat(stream.fileno())
    after=path.lstat()
    def stamp(item):
        return (item.st_dev,item.st_ino,item.st_mode,item.st_size,item.st_mtime_ns,item.st_ctime_ns)
    require(stamp(before)==stamp(opened)==stamp(completed)==stamp(after) and
            len(data)==before.st_size and len(data)<=LIMIT_BYTES,'Evidence file changed during capsule capture')
    return dict(path=path.relative_to(root).as_posix(),bytes=len(data),sha256=sha(data),
        git_blob_sha=blob_sha(data),mode=stat.S_IMODE(opened.st_mode),base64=base64.b64encode(data).decode('ascii'))

def emit_capsule(out,report):
    files=[]
    for path in sorted(out.rglob('*')):
        require(not path.is_symlink(),'Unexpected symlink in evidence')
        if path.is_file():
            files.append(capsule_file(path,out))
    logical_bytes=sum(row['bytes'] for row in files)
    require(len(files)<=LIMIT_FILES and logical_bytes<=LIMIT_BYTES,'Complete evidence exceeds capsule limits')
    capsule=dict(schema='heptakernel.ccitt-itu-c-reference-evidence-capsule.v1',
        evidence_kind='C_REFERENCE',status=report['status'],github=report.get('github'),
        file_count=len(files),logical_bytes=logical_bytes,files=files,
        system_tool_binaries_included=False,
        system_tool_scope='Python/GCC/helper identities and compiler-driver captures are retained; runner system binaries are external tools')
    payload=(json.dumps(capsule,sort_keys=True,separators=(',',':'))+'\n').encode('utf-8')
    require(len(payload)<=LIMIT_BYTES,'Complete JSON capsule exceeds 16 MiB; nothing may be dropped')
    (out/'evidence-capsule.json').write_bytes(payload)
    encoded=base64.b64encode(payload).decode('ascii')
    pieces=[encoded[index:index+CHUNK_BYTES] for index in range(0,len(encoded),CHUNK_BYTES)]
    digest=sha(payload)
    header=dict(bytes=len(payload),sha256=digest,capsule_id=digest,git_blob_sha=blob_sha(payload),
        parts=len(pieces),status=report['status'],github=report.get('github'),encoding='base64-utf8-json',
        evidence_kind='C_REFERENCE')
    print('HEPTA_CCITT_C_REFERENCE_CAPSULE_BEGIN '+json.dumps(header,sort_keys=True),flush=True)
    for index,piece in enumerate(pieces):
        print('HEPTA_CCITT_C_REFERENCE_CAPSULE_PART '+digest+' '+str(index)+' '+str(len(pieces))+' '+piece,flush=True)
    print('HEPTA_CCITT_C_REFERENCE_CAPSULE_END '+json.dumps(header,sort_keys=True),flush=True)

def main(args):
    require(args.output.is_absolute(),'Output must be absolute')
    out=args.output
    require(out.parent.resolve(strict=True)==out.parent and not out.is_relative_to(ROOT),
            'Fresh external output with direct parents required')
    out.mkdir(mode=0o700)
    for name in ('commands','phases','orchestration','temporary'):
        (out/name).mkdir(mode=0o700)
    report=dict(schema=SCHEMA,status='RUNNING',evidence_kind='C_REFERENCE',source_base=BASE,
        full_linux_acceptance='HOLD',HIA_compiler_calls=0,HIA_target_calls=0,source_VM_calls=0,
        original_C_target_calls=0,target_library_loads=0,guest_executions=0,
        phase_invocations_attempted={phase:0 for phase in PHASES},commands=[],phase_reports={},
        historical_source_VM_calls_in_this_campaign=0,
        original_C_compile_attempts=0,original_C_compilations=0,original_C_driver_processes_started=0,
        expected_reference_input_count=66,expected_reference_input_bytes=530289,
        started_utc=utc(),system_tool_binaries_included=False)
    started=time.monotonic_ns();expected={};orchestration={};manifest=None;work=out/'workspace'
    write_json(out/'campaign.json',report)
    try:
        install_interrupts()
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
                not sys.flags.optimize and __debug__,'Use isolated unoptimized -I -S -B Python')
        require(os.environ.get('GITHUB_EVENT_NAME')=='push' and
                os.environ.get('GITHUB_REF')=='refs/heads/'+BRANCH and
                os.environ.get('GITHUB_RUN_ATTEMPT')=='1' and
                os.environ.get('GITHUB_REPOSITORY')==REPOSITORY,'Unexpected first-run GitHub context')
        head=os.environ['GITHUB_SHA'];run_id=os.environ['GITHUB_RUN_ID']
        require(len(head)==40 and all(c in '0123456789abcdef' for c in head) and
                run_id.isdigit() and int(run_id)>0,'Invalid GitHub head or run')
        require((ROOT/'.git/HEAD').read_text().strip()==head,'Checkout is not the event detached head')
        report['github']={key:os.environ[key] for key in
            ('GITHUB_SHA','GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT','GITHUB_EVENT_NAME','GITHUB_REF','GITHUB_REPOSITORY')}
        event=read_json(os.environ['GITHUB_EVENT_PATH'])
        require(event['after']==head and event['ref']=='refs/heads/'+BRANCH and
                event['repository']['full_name']==REPOSITORY,'GitHub event payload differs')
        require(event.get('created') is True and event.get('before')=='0'*40 and
                event.get('deleted') is False,'Only the first branch-creation event is admitted')
        if event.get('head_commit') is not None:
            require(event['head_commit']['id']==head,'Event head_commit differs')
        write_json(out/'github-event-selected.json',dict(after=event['after'],before=event.get('before'),
            ref=event['ref'],repository=event['repository']['full_name'],created=event.get('created'),
            deleted=event.get('deleted'),forced=event.get('forced'),head_commit_id=None if
            event.get('head_commit') is None else event['head_commit']['id']))
        require(sorted((ROOT/'.github/workflows').iterdir())==[ROOT/WORKFLOW],
                'The fixture contains more than the single dedicated workflow')
        report['python']=dict(executable=sys.executable,resolved=str(Path(sys.executable).resolve()),
            version=sys.version,binary=identity(Path(sys.executable).resolve()))
        for name,destination in ((CONTROLLER,'controller.py'),(WORKFLOW,'workflow.yml'),(MANIFEST,'inputs.json')):
            item=identity(ROOT/name);orchestration[name]=item
            copy_new(ROOT/name,out/'orchestration'/destination,item)
        report['orchestration_inputs']=orchestration
        raw_manifest=(ROOT/MANIFEST).read_bytes()
        require(len(raw_manifest)==INPUT_MANIFEST_BYTES and sha(raw_manifest)==INPUT_MANIFEST_SHA,
                'C reference input manifest differs')
        manifest=strict(raw_manifest)
        require(manifest['schema']=='heptakernel.ccitt-itu-first-c-reference-inputs.v1' and
                manifest['base_commit']==BASE and manifest['branch']==BRANCH and
                manifest['reference_input_count']==66 and manifest['reference_input_bytes']==530289,
                'Fixture source binding differs')
        expected=frozen_inputs(ROOT,manifest);report['frozen_inputs']=expected
        write_json(out/'frozen-inputs.json',expected);write_json(out/'campaign.json',report)
        report['phase_invocations_attempted']['discover']+=1
        discovered=run_child(out,report,'discover',ROOT,120)
        require(discovered['source_inputs_before']==discovered['source_inputs_after']==expected,
                'Full-checkout source discovery differs from frozen inputs')
        report['phase_reports']['discover']=identity(out/'phases/discover/report.json')
        verify_inputs(ROOT,expected);verify_inputs(ROOT,orchestration)
        work.mkdir(mode=0o700)
        for name,item in expected.items():
            copy_new(ROOT/name,work/name,item)
        report['workspace_inputs']=verify_inputs(work,expected)
        write_json(out/'campaign.json',report)
        for phase,timeout in (('provenance',180),('build',600),('verify',180)):
            verify_inputs(ROOT,expected);verify_inputs(ROOT,orchestration);verify_inputs(work,expected)
            report['phase_invocations_attempted'][phase]+=1
            result=run_child(out,report,phase,work,timeout)
            require(result['source_inputs_before']==result['source_inputs_after']==result['source_inputs_final']==expected,
                    'Worker source binding differs from first freeze')
            require(all(result[key]==0 for key in ('original_C_target_calls','HIA_target_calls',
                'HIA_compiler_calls','source_VM_calls','target_library_loads','guest_executions')),
                'Worker crossed target execution boundary')
            report['phase_reports'][phase]=identity(out/'phases'/phase/'report.json')
            verify_inputs(ROOT,expected);verify_inputs(ROOT,orchestration);verify_inputs(work,expected)
            write_json(out/'campaign.json',report)
        built=read_json(out/'reference-build/report.json')
        require(built['status']=='BUILT' and built['original_c_compiler_attempts']==2 and
                built['original_c_compilations']==2 and built['compiler_driver_processes_started']==7,
                'Final C reference process inventory differs')
        require(all(built[key]==0 for key in ('original_c_calls','hia_calls','library_loads','guest_executions')),
                'Reference build crossed target boundary')
        require(set(built['source_inputs'])==set(expected),'Reference build input set differs')
        for name,item in expected.items():
            require(built['source_inputs'][name]==dict(path=str(work/name),bytes=item['bytes'],
                sha256=item['sha256'],mode=item['mode']),'Reference build source identity differs')
        require(built['exports']==['oracle_crc_ccitt','oracle_crc_ccitt_byte','oracle_crc_itu_t','oracle_crc_itu_t_byte'] and
                len(built['libraries'])==2,'Original C library/export inventory differs')
        for library in built['libraries']:
            require(set(library['original_tables'])=={'crc_ccitt_table','crc_itu_t_table'} and
                    not library['undefined_symbols'] and not library['needed_libraries'],
                    'Original C tables/import gate differs')
            require(all(table['bytes']==512 and table['source_linkage']=='external' and
                        table['load_mapping']['flags']==4 for table in library['original_tables'].values()),
                    'Original external const table mapping differs')
        report.update(reference_report=identity(out/'reference-build/report.json'),
            original_C_compile_attempts=2,original_C_compilations=2,original_C_driver_processes_started=7,
            provenance_tests_completed=17,internal_build_file_verifications=1,independent_file_verifications=1,
            final_checkout_inputs=verify_inputs(ROOT,expected),final_workspace_inputs=verify_inputs(work,expected),
            final_orchestration_inputs=verify_inputs(ROOT,orchestration),
            external_system_tools=dict(python=report['python'],compiler=built['compiler'],helpers=built['toolchain']),
            status=SUCCESS)
        require(all(report['phase_invocations_attempted'][phase]==1 for phase in PHASES),'A phase was repeated')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        (out/'traceback.txt').write_text(report['traceback'],encoding='utf-8')
    finally:
        report['ended_utc']=utc();report['duration_monotonic_ns']=time.monotonic_ns()-started
        reference_report=out/'reference-build/report.json'
        attempted_build=report['phase_invocations_attempted']['build']>0
        report['C_counter_status']='UNKNOWN_AFTER_BUILD_ATTEMPT' if attempted_build else 'EXACT_ZERO_BEFORE_BUILD_ATTEMPT'
        if attempted_build:
            report.update(original_C_compile_attempts=None,original_C_compilations=None,
                          original_C_driver_processes_started=None)
        if reference_report.is_file():
            try:
                observed=read_json(reference_report)
                report['actual_reference_counters_at_exit']={key:observed.get(key) for key in (
                    'status','original_c_compiler_attempts','original_c_compilations',
                    'compiler_driver_processes_started','original_c_calls','hia_calls','library_loads','guest_executions')}
                fields=('original_c_compiler_attempts','original_c_compilations','compiler_driver_processes_started')
                require(observed['schema']=='heptakernel.linux-crc-ccitt-itu-reference.v1' and
                        observed['status'] in ('BUILT','FAIL') and
                        all(type(observed[key]) is int and observed[key]>=0 for key in fields),
                        'Reference report has no terminal exact C counters')
                commands=observed['commands']
                require(all(type(row['started']) is bool and type(row['compilation']) is bool for row in commands) and
                        observed['original_c_compiler_attempts']==sum(row['compilation'] for row in commands) and
                        observed['compiler_driver_processes_started']==sum(row['started'] for row in commands) and
                        0<=observed['original_c_compilations']<=observed['original_c_compiler_attempts']<=2 and
                        observed['compiler_driver_processes_started']<=7,'Terminal reference counter inventory differs')
                report.update(original_C_compile_attempts=observed['original_c_compiler_attempts'],
                    original_C_compilations=observed['original_c_compilations'],
                    original_C_driver_processes_started=observed['compiler_driver_processes_started'],
                    C_counter_status='EXACT_FROM_TERMINAL_REFERENCE_REPORT')
            except BaseException as error:
                report['reference_report_read_error']=repr(error)
        if report['status']==SUCCESS and (report['C_counter_status']!='EXACT_FROM_TERMINAL_REFERENCE_REPORT' or
            (report['original_C_compile_attempts'],report['original_C_compilations'],
             report['original_C_driver_processes_started'])!=(2,2,7)):
            report.update(status='FAIL',counter_error='Successful status lacks exact terminal C counters')
        required=['orchestration/controller.py','orchestration/workflow.yml','orchestration/inputs.json','frozen-inputs.json']
        required+=['workspace/'+name for name in expected]
        required+=['reference-build/inputs/'+name for name in expected]
        required+=['commands/'+phase+'.'+stream for phase in PHASES for stream in ('stdout','stderr')]
        required+=['phases/'+phase+'/'+name for phase in PHASES for name in ('report.json','audit.json')]
        required+=['phases/provenance/unittest-results.json','phases/build/compiler-processes.json',
            'reference-build/report.json','reference-build/crc-ccitt-itu-reference.c']
        required+=['reference-build/reference-'+str(index)+suffix for index in (1,2) for suffix in ('.so','.d')]
        required+=['reference-build/'+label+'.'+stream for label in
            ('compiler-version','locate-cc1','locate-as','locate-collect2','locate-ld','compile-1','compile-2')
            for stream in ('stdout','stderr')]
        report['missing_expected_files']=[name for name in required if not (out/name).is_file()]
        if report['status']==SUCCESS and report['missing_expected_files']:
            report.update(status='FAIL',missing_output_error='Successful status lacks required evidence')
        write_json(out/'campaign.json',report)
        try:
            emit_capsule(out,report)
        except BaseException as error:
            report.update(status='FAIL',capsule_error=repr(error),capsule_traceback=traceback.format_exc())
            write_json(out/'campaign.json',report)
            print('HEPTA_CCITT_C_REFERENCE_CAPSULE_ERROR '+json.dumps(dict(
                status='FAIL',error=repr(error),github=report.get('github'),
                complete_artifact_preserved=True),sort_keys=True),flush=True)
    return 0 if report['status']==SUCCESS else 1

def entry():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--worker',choices=PHASES)
    parser.add_argument('--repository-root',type=Path)
    parser.add_argument('--campaign-output',type=Path)
    parser.add_argument('--phase-output',type=Path)
    args=parser.parse_args()
    if args.worker is not None:
        require(args.output is None and all(path is not None and path.is_absolute() for path in
            (args.repository_root,args.campaign_output,args.phase_output)),'Invalid worker invocation')
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
                not sys.flags.optimize and __debug__,'Use isolated unoptimized -I -S -B Python')
        return worker(args)
    require(args.output is not None and args.repository_root is None and
            args.campaign_output is None and args.phase_output is None,'Invalid campaign invocation')
    return main(args)

if __name__=='__main__':
    raise SystemExit(entry())
