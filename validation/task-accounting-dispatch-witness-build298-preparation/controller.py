#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One bounded six-object build and original-report verification; no subject entries."""
from __future__ import annotations
import ast,hashlib,json,os,resource,shutil,signal,stat,subprocess,sys,tarfile,threading,time,traceback
from pathlib import Path
SOURCE_DIR=Path(__file__).resolve().parent
WORKSPACE=SOURCE_DIR.parents[1]
HERE=SOURCE_DIR.parent/"controller-execution01"
ROOT=SOURCE_DIR.parent/"source-root"
VALIDATOR=ROOT/"tests/validate_dispatch_witness_build298.py"
OUTPUT=Path("/tmp/heptakernel-284970-dispatch-witness-build298/execution01/native")
PLAN=SOURCE_DIR/"plan.json"
MANIFEST=SOURCE_DIR/"input-manifest.json"
KEY="heptakernel-284970-dispatch-witness-build298-controller-execution01"
FIXED_LIMITS={'cpu_count': 1,
 'selected_cpu': 4,
 'child_nice_increment': 15,
 'address_space_bytes_per_child': 2147483648,
 'cpu_soft_grace_seconds': 30,
 'cpu_hard_grace_seconds': 35,
 'workspace_minimum_bytes': 33554432,
 'tmp_minimum_bytes': 262144000,
 'raw_per_file_bytes': 33554432,
 'raw_total_bytes': 100663296,
 'raw_file_count': 256,
 'archive_bytes': 16777216,
 'retention_metadata_reserve_bytes': 2097152,
 'sample_interval_seconds': 0.25,
 'term_grace_seconds': 5.0,
 'aggregate_cgroup_limit_not_claimed': True,
 'sampled_aggregate_guard_not_a_kernel_quota': True,
 'core_dump_bytes': 0,
 'fixed_native_stack_bytes': 65536}

def identity(path):
    p = Path(path).resolve()
    raw = p.read_bytes()
    return dict(path=str(p), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def write_json(path, value):
    path = Path(path)
    raw = (json.dumps(value, sort_keys=True, indent=2)+'\n').encode()
    temporary = path.with_name(path.name+'.new')
    with temporary.open('wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes() == raw

def finish_process_group(process,grace_seconds=5.0,kill_seconds=5.0):
    """Confirm our isolated child and its process group have stopped."""
    receipt=dict(pid=process.pid,status='UNKNOWN',leader_returncode=None,group_absent=False,
        signals=[],errors=[],cleanup_started_monotonic=time.monotonic())
    def inspect():
        receipt['leader_returncode']=process.poll()
        try:os.killpg(process.pid,0);receipt['group_absent']=False
        except ProcessLookupError:receipt['group_absent']=True
        return receipt['leader_returncode'] is not None and receipt['group_absent']
    def wait_until(deadline):
        while True:
            if inspect():return True
            remaining=deadline-time.monotonic()
            if remaining<=0:return False
            time.sleep(min(0.02,remaining))
    try:
        if inspect():
            receipt['status']='TERMINAL_CONFIRMED';return receipt
        for sig,seconds in ((signal.SIGTERM,grace_seconds),(signal.SIGKILL,kill_seconds)):
            try:
                os.killpg(process.pid,sig)
                receipt['signals'].append(dict(signal=int(sig),outcome='DELIVERED'))
            except ProcessLookupError:
                receipt['signals'].append(dict(signal=int(sig),outcome='GROUP_ALREADY_ABSENT'))
            if wait_until(time.monotonic()+seconds):
                receipt['status']='TERMINAL_CONFIRMED';break
        inspect()
    except BaseException as error:
        receipt['errors'].append(repr(error))
        try:
            os.killpg(process.pid,signal.SIGKILL)
            receipt['signals'].append(dict(signal=int(signal.SIGKILL),outcome='DELIVERED_AFTER_ERROR'))
        except ProcessLookupError:
            receipt['signals'].append(dict(signal=int(signal.SIGKILL),outcome='GROUP_ALREADY_ABSENT'))
        except BaseException as kill_error:receipt['errors'].append(repr(kill_error))
        try:
            if wait_until(time.monotonic()+kill_seconds):receipt['status']='TERMINAL_CONFIRMED'
        except BaseException as inspect_error:receipt['errors'].append(repr(inspect_error))
    finally:
        receipt['elapsed_seconds']=time.monotonic()-receipt['cleanup_started_monotonic']
    return receipt

def execute_phase(spec,phase,commands,save,child_limits):
    """Keep process termination independent of every evidence-write operation."""
    label=spec['label'];start=time.monotonic();process=None;failure=None
    stdout=commands/(label+'.stdout');stderr=commands/(label+'.stderr')
    phase['evidence_errors']=[]
    try:
        with stdout.open('xb') as out,stderr.open('xb') as err:
            try:
                process=subprocess.Popen(spec['argv'],cwd=ROOT,
                    env={'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'},
                    stdout=out,stderr=err,start_new_session=True,preexec_fn=child_limits)
                phase.update(pid=process.pid,status='RUNNING');save()
                try:phase['wait_returncode']=process.wait(timeout=spec['timeout_seconds'])
                except subprocess.TimeoutExpired:phase['wall_timeout']=True
            finally:
                if process is not None:
                    phase['termination']=finish_process_group(process)
                    phase['returncode']=phase['termination']['leader_returncode']
    except BaseException as error:
        failure=error;phase['execution_error']=repr(error)
    finally:
        phase['elapsed_seconds']=time.monotonic()-start
        terminal=phase.get('termination',{}).get('status')=='TERMINAL_CONFIRMED'
        unexpected_group_cleanup=bool(phase.get('termination',{}).get('signals')) and 'wait_returncode' in phase
        phase['unexpected_group_cleanup_after_wait']=unexpected_group_cleanup
        phase['status']=('PASS' if failure is None and terminal and phase.get('returncode')==0
            and not phase.get('wall_timeout') and not unexpected_group_cleanup else
            'UNKNOWN' if process is not None and not terminal else 'FAIL')
        for key,path in (('stdout',stdout),('stderr',stderr)):
            try:
                if path.is_file():phase[key]=identity(path)
            except BaseException as error:phase['evidence_errors'].append(dict(stage=key,error=repr(error)))
        if phase.get('returncode') is not None:
            try:
                exit_path=commands/(label+'.exit');exit_path.write_text(str(phase['returncode'])+'\n')
                phase['exit']=identity(exit_path)
            except BaseException as error:phase['evidence_errors'].append(dict(stage='exit',error=repr(error)))
        if phase['evidence_errors'] and phase['status']=='PASS':phase['status']='FAIL'
        try:save()
        except BaseException as error:
            phase['evidence_errors'].append(dict(stage='phase-save',error=repr(error)))
            if phase['status']=='PASS':phase['status']='FAIL'
            if failure is None:failure=error
    if failure is not None:raise failure
    assert phase['status']=='PASS',(label,phase)
    return phase

def retain_output(label):
    """Retain complete, unchanged raw output on the durable workspace."""
    paths = sorted(p for p in OUTPUT.rglob('*') if p.is_file())
    assert all(not p.is_symlink() for p in OUTPUT.rglob('*'))
    members = {str(p.relative_to(OUTPUT)): identity(p) for p in paths}
    archive = HERE / (label+'-original-output.tar.xz')
    with tarfile.open(archive, 'x:xz', preset=6) as tf:
        for p in paths:
            tf.add(p, arcname=str(p.relative_to(OUTPUT)), recursive=False)
    with tarfile.open(archive, 'r:xz') as tf:
        assert tf.getnames() == list(members)
        for member in tf:
            assert member.isfile()
            raw = tf.extractfile(member).read()
            row = members[member.name]
            assert len(raw) == row['bytes']
            assert hashlib.sha256(raw).hexdigest() == row['sha256']
            assert raw == (OUTPUT/member.name).read_bytes()
    receipt = dict(schema='heptakernel.raw-output-retention.v1', archive=identity(archive),
                   original_root=str(OUTPUT), report_paths_not_rewritten=True,
                   full_bytes_read_back=True, files=members)
    write_json(HERE/(label+'-retention.json'), receipt)
    return identity(HERE/(label+'-retention.json'))

def scan_outputs(roots):
    """Sample only regular files in owned output roots, without following links."""
    files = total = largest = 0
    for root in roots:
        if not root.exists():
            continue
        assert not root.is_symlink() and root.is_dir(),str(root)
        for directory,dirs,names in os.walk(root,followlinks=False):
            for name in dirs:
                assert not (Path(directory)/name).is_symlink(),str(Path(directory)/name)
            for name in names:
                path = Path(directory)/name
                try:
                    row = path.lstat()
                except FileNotFoundError:
                    continue  # Atomic counters/report replacement can remove a .new file.
                assert stat.S_ISREG(row.st_mode),str(path)
                files += 1
                total += row.st_size
                largest = max(largest,row.st_size)
    return dict(files=files,bytes=total,largest_file_bytes=largest)

class OutputBudget:
    """Sampled aggregate stop guard; per-file RLIMIT_FSIZE is a separate hard ceiling."""
    def __init__(self,phase,roots,budget):
        self.phase,self.roots,self.budget = phase,roots,budget
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self.monitor,name="owned244-output-budget",daemon=True)
        self.receipt = dict(status="NOT_STARTED",samples=0,maximum_observed_bytes=0,
            maximum_observed_files=0,maximum_observed_file_bytes=0,violation=None,signals=[],errors=[],
            sampled_aggregate_guard_not_a_kernel_aggregate_quota=True)
        self.first_signal_at = None
        self.started = False

    def monitor(self):
        self.receipt["status"] = "MONITORING"
        while not self.stop_event.is_set():
            try:
                observed = scan_outputs(self.roots)
                self.receipt["samples"] += 1
                for target,source in (("maximum_observed_bytes","bytes"),
                    ("maximum_observed_files","files"),("maximum_observed_file_bytes","largest_file_bytes")):
                    self.receipt[target] = max(self.receipt[target],observed[source])
                if (observed["bytes"] > self.budget["raw_total_bytes"] or
                    observed["files"] > self.budget["raw_file_count"] or
                    observed["largest_file_bytes"] > self.budget["raw_per_file_bytes"]):
                    if self.receipt["violation"] is None:
                        self.receipt["violation"] = dict(kind="OUTPUT_BUDGET",observed=observed,monotonic=time.monotonic())
            except BaseException as error:
                self.receipt["errors"].append(repr(error))
                if self.receipt["violation"] is None:
                    self.receipt["violation"] = dict(kind="OUTPUT_SCAN_ERROR",error=repr(error),monotonic=time.monotonic())
            pid = self.phase.get("pid")
            if self.receipt["violation"] is not None and pid is not None:
                now = time.monotonic()
                signum = None
                if self.first_signal_at is None:
                    self.first_signal_at = now
                    signum = signal.SIGTERM
                elif now-self.first_signal_at >= self.budget["term_grace_seconds"]:
                    if not any(row["signal"] == "SIGKILL" for row in self.receipt["signals"]):
                        signum = signal.SIGKILL
                if signum is not None:
                    row = dict(signal=signal.Signals(signum).name,pid=pid,monotonic=now)
                    try:
                        os.killpg(pid,signum)
                        row["result"] = "SENT"
                    except ProcessLookupError:
                        row["result"] = "GROUP_ALREADY_ABSENT"
                    except BaseException as error:
                        row.update(result="ERROR",error=repr(error))
                    self.receipt["signals"].append(row)
            self.stop_event.wait(self.budget["sample_interval_seconds"])
        self.receipt["status"] = "STOPPED"

    def start(self):
        assert not self.started
        self.thread.start()
        self.started = True

    def finish(self):
        self.stop_event.set()
        if self.started:
            self.thread.join(timeout=2.0)
            assert not self.thread.is_alive(),"Output monitor did not stop"
        observed = scan_outputs(self.roots)
        self.receipt["final_observation"] = observed
        if (observed["bytes"] > self.budget["raw_total_bytes"] or
            observed["files"] > self.budget["raw_file_count"] or
            observed["largest_file_bytes"] > self.budget["raw_per_file_bytes"]):
            if self.receipt["violation"] is None:
                self.receipt["violation"] = dict(kind="FINAL_OUTPUT_BUDGET",observed=observed)
        return self.receipt

def retain_bounded(label,root,budget,report):
    """Use unchanged retention with a hard archive file cap; keep any partial archive."""
    global OUTPUT
    root = Path(root)
    original_output = OUTPUT
    previous_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
    previous_signal = signal.getsignal(signal.SIGXFSZ)
    free = shutil.disk_usage(HERE).free
    cap = min(budget["archive_bytes"],max(0,free-budget["retention_metadata_reserve_bytes"]))
    if previous_limit[1] != resource.RLIM_INFINITY:
        cap = min(cap,previous_limit[1])
    record = dict(label=label,original_root=str(root),status="STARTING",
        free_bytes_before=free,archive_hard_cap_bytes=cap,
        partial_archive_is_not_a_complete_retention_receipt=True)
    report.setdefault("retention_attempts",[]).append(record)
    archive_path = HERE/(label+"-original-output.tar.xz")
    try:
        assert cap >= 4096,"No room to retain evidence while reserving failure metadata"
        assert root.is_dir() and not archive_path.exists()
        OUTPUT = root
        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE,(cap,previous_limit[1]))
        retained = retain_output(label)
        assert archive_path.stat().st_size <= cap
        with archive_path.open("rb") as stream:
            os.fsync(stream.fileno())
        saved = json.loads(Path(retained["path"]).read_bytes())
        with tarfile.open(archive_path,"r:xz") as archive:
            entries = archive.getmembers()
            assert len(entries) == len(saved["files"])
            for member in entries:
                path = root/member.name
                assert member.isfile() and not member.issym() and not member.islnk()
                assert stat.S_IMODE(member.mode) == stat.S_IMODE(path.stat().st_mode)
                assert archive.extractfile(member).read() == path.read_bytes()
        record.update(status="COMPLETE_BYTES_AND_MODES_READ_BACK",receipt=retained,archive=identity(archive_path))
        return retained
    except BaseException as error:
        record.update(status="RETENTION_FAILURE",error=repr(error))
        if archive_path.is_file():
            try:
                record["partial_or_unverified_archive"] = identity(archive_path)
            except BaseException as read_error:
                record["partial_archive_identity_error"] = repr(read_error)
        raise
    finally:
        OUTPUT = original_output
        resource.setrlimit(resource.RLIMIT_FSIZE,previous_limit)
        signal.signal(signal.SIGXFSZ,previous_signal)

def verify_bound_inputs(plan):
    assert identity(MANIFEST)==plan["input_manifest"]
    manifest=json.loads(MANIFEST.read_bytes())
    assert manifest["schema"]=="heptakernel.dispatch-witness298.build-input-manifest.v1"
    rows=manifest["sources"];actual={}
    for p in ROOT.rglob("*"):
        assert not p.is_symlink(),str(p)
        if p.is_file():actual[str(p.relative_to(ROOT))]=p
    assert set(actual)==set(rows)
    for name,row in rows.items():
        current=identity(actual[name])
        assert {k:current[k] for k in ("bytes","sha256","git_blob")}=={k:row[k] for k in ("bytes","sha256","git_blob")},name
        assert stat.S_IMODE(actual[name].stat().st_mode)==row["mode"],name
    asts={}
    for name,digest in manifest["critical_ASTs"].items():
        asts[name]=hashlib.sha256(ast.dump(ast.parse((ROOT/name).read_bytes()),include_attributes=False).encode()).hexdigest()
        assert asts[name]==digest,name
    for row in manifest["external_files"]:
        p=Path(row["path"]);current=identity(p)
        assert current=={k:row[k] for k in ("path","bytes","sha256","git_blob")}
        assert stat.S_IMODE(p.stat().st_mode)==row["mode"]
    assert identity(VALIDATOR)==plan["validator"]
    assert identity(ROOT/"compatibility/task-accounting-dispatch-witness-build-freeze.json")==plan["source_freeze"]
    return dict(source_files=len(rows),critical_ASTs=asts,external_files=len(manifest["external_files"]),
        complete_bytes_and_modes_unchanged=True,project_modules_imported=False)

def validate_build_report(answer,plan):
    raw=(OUTPUT/"report.json").read_bytes();native=json.loads(raw)
    assert answer["status"]==native["status"]=="COMPILED"
    assert (native["object_count"],native["record_count"],native["external_relocations"],
        native["export_count"],native["metadata_bytes"])==(6,22,13,14,7232)
    assert (native["completed_component_source_pairs"],native["completed_component_compiles"])==(6,12)
    assert native["completed_roles"]==["witness","receipt","caller","coordinator","leaf","group"]
    assert native["compiler_invocation_total"] is None
    assert native["subject_entry_calls"]==native["direct_provider_entry_calls"]==native["host_entries"]==0
    assert native["graph"]["linked"]["native_observations"]==[]
    gate=native["graph"]["prelink"]
    assert (gate["objects"],gate["records"],gate["relocations"])==(6,22,13)
    text=native["native_text_binding"]
    assert text["all_fourteen_exports_preserved"] and text["only_thirteen_declared_rel32_changed"]
    assert text["metadata"]["bytes"]==7232 and text["metadata"]["record_counts"]==[2,6,4,6,3,1]
    assert native["stack"]["required_stack_bytes"]<=native["stack"]["fixed_stack_bytes"]==65536
    assert len(native["stack"]["exports"])==14
    manifest=json.loads(MANIFEST.read_bytes())
    assert set(native["source_inputs"])==set(manifest["sources"])
    assert native["source_check"]["fresh_critical_ASTs"]==manifest["critical_ASTs"]
    assert native["full_linux_acceptance"]=="HOLD"
    return native,raw

def disk_observation():
    return dict(workspace_available_bytes=shutil.disk_usage(WORKSPACE).free,
        tmp_available_bytes=shutil.disk_usage("/tmp").free,workspace_minimum_bytes=32*1024**2,
        tmp_minimum_bytes=250*1024**2,observed_monotonic=time.monotonic())


def main():
    if sys.flags.optimize or not __debug__:
        raise RuntimeError("Dispatch-witness build controller requires unoptimized Python")
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.version_info[:2]==(3,12) and len(sys.argv)==1
    plan_id=identity(PLAN);plan=json.loads(PLAN.read_bytes())
    assert plan["schema"]=="heptakernel.dispatch-witness298.build-plan.v1"
    assert identity(__file__)==plan["driver"]
    assert plan["execution_key"]==KEY and plan["output"]==str(OUTPUT)
    assert plan["runtime_directory"]==str(HERE) and plan["root_source"]==str(ROOT)
    assert plan["limits"]==FIXED_LIMITS
    phases=[
        dict(label="build",timeout_seconds=1200,argv=[sys.executable,"-I","-S","-B",str(VALIDATOR),
            "--core-compiler",plan["core_compiler"],"--disjoint-compiler-dir",plan["disjoint_compiler_directory"],"--output",str(OUTPUT)]),
        dict(label="native-verify",timeout_seconds=300,argv=[sys.executable,"-I","-S","-B",str(VALIDATOR),
            "--verify-only",str(OUTPUT/"report.json")])]
    assert plan["phases"]==phases
    approval_path=SOURCE_DIR/"launch-review.json"
    approval_id=identity(approval_path);approval=json.loads(approval_path.read_bytes())
    assert approval["status"]=="SOURCE_REVIEW_PASS_EXECUTION_AUTHORIZED" and approval["reviewer"]=="/root"
    for key,value in dict(driver=plan["driver"],plan=plan_id,execution_key=KEY,
        validator=plan["validator"],input_manifest=plan["input_manifest"],source_freeze=plan["source_freeze"],
        authorized_phases=["build","native-verify"],maximum_subject_entries=0).items():
        assert approval[key]==value,key
    assert approval["source_and_validator_reviewed"] is True
    assert not HERE.exists() and not OUTPUT.parent.exists(),"Unique attempt only; UNKNOWN never permits retry"
    HERE.mkdir(exist_ok=False);started=time.monotonic()
    report=dict(schema="heptakernel.dispatch-witness298.bounded-build-controller.v1",
        execution_key=KEY,status="PREFLIGHT",plan=plan_id,approval=approval_id,output=str(OUTPUT),
        phases=[dict(p,status="NOT_STARTED")for p in phases],resource_limits=FIXED_LIMITS,
        actual_graph=None,actual_component_compiles=None,subject_entry_calls=0,direct_provider_entry_calls=0,
        host_entries=0,compiler_invocation_total=None,full_linux_acceptance="HOLD",retention_attempts=[])
    commands=OUTPUT.parent/"commands";original_native=None;active_guard=[None]
    def save():
        report["elapsed_seconds"]=time.monotonic()-started
        write_json(HERE/"report.json",report)
        watch=active_guard[0]
        if watch is not None and watch.phase.get("pid")is not None and not watch.started:watch.start()
    def check():
        assert identity(PLAN)==plan_id and identity(__file__)==plan["driver"]
        assert identity(approval_path)==approval_id
        return verify_bound_inputs(plan)
    try:
        write_json(HERE/"attempt-claimed.json",dict(execution_key=KEY,plan=plan_id,
            approval=approval_id,pid=os.getpid(),status="PREFLIGHT_NO_CHILD_STARTED"))
        save();report["preflight_inputs"]=check()
        allowed=sorted(os.sched_getaffinity(0))
        assert 4 in allowed and not any(n.startswith("HEPTA")for n in os.environ)
        report["environment"]=dict(uname=list(os.uname()),python_version=sys.version,allowed_cpus=allowed,selected_cpu=4)
        observed=disk_observation();report["initial_disk_observation"]=observed;save()
        assert observed["workspace_available_bytes"]>=32*1024**2 and observed["tmp_available_bytes"]>=250*1024**2
        OUTPUT.parent.mkdir(parents=True,exist_ok=False);commands.mkdir(exist_ok=False)
        write_json(HERE/"execution-started.json",dict(execution_key=KEY,plan=plan_id,
            pid=os.getpid(),monotonic=time.monotonic(),output=str(OUTPUT)))
        report["status"]="RUNNING";save()
        for index,spec in enumerate(phases):
            phase=report["phases"][index];phase["inputs_before"]=check()
            if index:
                assert report["after_build_retention"] and report["after_build_command_retention"]
                assert (OUTPUT/"report.json").read_bytes()==original_native
                assert identity(OUTPUT/"report.json")==report["build_original_report"]
            seconds=spec["timeout_seconds"]
            def child_limits():
                os.nice(15);os.sched_setaffinity(0,{4})
                resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
                resource.setrlimit(resource.RLIMIT_CPU,(seconds+30,seconds+35))
                resource.setrlimit(resource.RLIMIT_FSIZE,(FIXED_LIMITS["raw_per_file_bytes"],FIXED_LIMITS["raw_per_file_bytes"]))
                resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            observed=disk_observation();phase["prelaunch_disk_observation"]=observed;save()
            assert observed["workspace_available_bytes"]>=32*1024**2 and observed["tmp_available_bytes"]>=250*1024**2
            watch=OutputBudget(phase,[commands,OUTPUT],FIXED_LIMITS);active_guard[0]=watch;phase_error=None
            try:
                execute_phase(spec,phase,commands,save,child_limits)
            except BaseException as error:
                phase_error=error
            finally:
                try:
                    phase["output_budget_observation"]=watch.finish()
                    for suffix in (".stdout",".stderr",".exit"):
                        p=commands/(spec["label"]+suffix)
                        if p.is_file():
                            with p.open("rb")as stream:os.fsync(stream.fileno())
                except BaseException as evidence_error:
                    phase["post_terminal_evidence_error"]=repr(evidence_error)
                    if phase_error is None:phase_error=evidence_error
                finally:active_guard[0]=None
            stable=phase.get("pid")is None or phase.get("termination",{}).get("status")=="TERMINAL_CONFIRMED"
            if stable:
                try:
                    kept=retain_bounded("after-"+spec["label"]+"-commands",commands,FIXED_LIMITS,report)
                    phase["terminal_command_retention"]=kept
                    report["after_build_command_retention"if not index else "after_verify_command_retention"]=kept
                except BaseException as retention_error:
                    phase["terminal_command_retention_error"]=repr(retention_error)
                    if phase_error is None:phase_error=retention_error
            else:
                phase["complete_command_retention_pending_unknown_group_terminal"]=True
                if phase_error is None:phase_error=RuntimeError("Unknown process group; complete archive is not stable")
            try:save()
            except BaseException as save_error:
                phase["terminal_phase_save_error"]=repr(save_error)
                if phase_error is None:phase_error=save_error
            if phase_error is not None:raise phase_error
            assert phase["output_budget_observation"]["violation"]is None and not phase["output_budget_observation"]["errors"]
            assert (commands/(spec["label"]+".stderr")).read_bytes()==b""
            answer=json.loads((commands/(spec["label"]+".stdout")).read_bytes())
            if not index:
                native,original_native=validate_build_report(answer,plan)
                report["build_original_report"]=identity(OUTPUT/"report.json")
                report["actual_graph"]=dict(objects=6,ABI_records=22,rel32=13,exports=14,metadata_bytes=7232,
                    required_stack_bytes=native["stack"]["required_stack_bytes"],fixed_stack_bytes=65536)
                report["actual_component_compiles"]=native["completed_component_compiles"]
                report["tool_compile_receipts"]=native["tool_compile_receipts"]
                report["after_build_retention"]=retain_bounded("after-build",OUTPUT,FIXED_LIMITS,report)
            else:
                assert answer["status"]=="NATIVE_REPORT_VERIFIED"
                assert (answer["objects"],answer["records"],answer["exports"],answer["relocations"],answer["metadata_bytes"])==(6,22,14,13,7232)
                assert answer["subject_entry_calls"]==answer["direct_provider_entry_calls"]==0
                assert answer["required_stack_bytes"]==report["actual_graph"]["required_stack_bytes"]
                assert (OUTPUT/"report.json").read_bytes()==original_native
                assert identity(OUTPUT/"report.json")==report["build_original_report"]
                report["after_verify_retention"]=retain_bounded("after-verify",OUTPUT,FIXED_LIMITS,report)
            phase["inputs_after"]=check();phase["validated_stdout_status"]=answer["status"];save()
        report["final_inputs"]=check()
        report.update(status="BUILD_AND_ORIGINAL_NATIVE_REPORT_VERIFIED",original_native_report_unchanged=True,
            native_admission_tool_executed=True,subject_entries_executed=False)
    except BaseException as error:
        report["status"]="UNKNOWN" if any(p.get("pid")is not None and
            p.get("termination",{}).get("status")!="TERMINAL_CONFIRMED"for p in report["phases"])else"FAIL"
        report["error"]=repr(error);report["traceback"]=traceback.format_exc()
        if report["status"]!="UNKNOWN":
            for label,root in (("failure-output",OUTPUT),("failure-commands",commands)):
                if root.is_dir():
                    try:report[label+"_retention"]=retain_bounded(label,root,FIXED_LIMITS,report)
                    except BaseException as keep_error:report[label+"_retention_error"]=repr(keep_error)
        else:report["complete_retention_pending_unknown_group_terminal"]=True
    finally:
        try:save()
        except BaseException as error:
            report["status"]="UNKNOWN"if report["status"]=="UNKNOWN"else"EVIDENCE_WRITE_FAILURE"
            print(json.dumps(dict(status=report["status"],error=repr(error),report_not_saved=True,execution_key=KEY)),file=sys.stderr)
            return 1
    print(json.dumps(dict(status=report["status"],report=str(HERE/"report.json"),
        elapsed_seconds=report["elapsed_seconds"],subject_entries=0,full_linux_acceptance="HOLD"),sort_keys=True))
    return 0 if report["status"]=="BUILD_AND_ORIGINAL_NATIVE_REPORT_VERIFIED"else 1


if __name__=="__main__":raise SystemExit(main())
