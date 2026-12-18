#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One root-authorized inventory/ordinary host/saved attempt; preparation never launches it.
Only fixed existing objects and complete, disjoint ordinary buffers are used.
No compiler calls. Twelve definitions retain the reviewed296 source unchanged.
This source template has no executable plan or actual298 binding at preparation.
"""
from __future__ import annotations
import ast
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import threading
import time
import traceback

SOURCE_DIR=Path(__file__).resolve().parent
WORKSPACE=SOURCE_DIR.parents[1]
HERE=SOURCE_DIR.parent/"controller-execution01"
HOST=SOURCE_DIR.parent/"source/host.py"
FROZEN=SOURCE_DIR.parent/"source/host-freeze.json"
ROOT=Path("/workspace/scratch/284970d60e09/local-dispatch-witness-build298-preparation/source-root")
NATIVE_REPORT=None  # Bound only by a separately reviewed, actual298 final plan.
OUTPUT=Path("/tmp/heptakernel-284970-dispatch-witness-host299/execution01/host")
PLAN=SOURCE_DIR/"plan.json"
MANIFEST=SOURCE_DIR/"input-manifest.json"
KEY="heptakernel-284970-dispatch-witness-host299-controller-execution01"
COUNTER_SCHEMA="heptakernel.dispatch-witness-fact-prefix299.v1"
DISPOSITIONS=("success","invalid","stale","incomplete")
ENTRY_EXPORTS=dict(observe="native_task_accounting_dispatch_witness_observe")
INPUT_ROLE=dict(observe="capsule")
ROLE_BYTES=dict(capsule=256,owner=800,work=2328)
# Resource ceilings stay fixed; actual298 stack requirement is separately bound from its report.
FIXED_LIMITS={'address_space_bytes_per_child': 2147483648, 'aggregate_cgroup_limit_not_claimed': True, 'archive_bytes': 16777216, 'child_nice_increment': 15, 'core_dump_bytes': 0, 'cpu_count': 1, 'cpu_hard_grace_seconds': 35, 'cpu_soft_grace_seconds': 30, 'fixed_native_stack_bytes': 65536, 'raw_file_count': 256, 'raw_per_file_bytes': 33554432, 'raw_total_bytes': 100663296, 'retention_metadata_reserve_bytes': 2097152, 'sample_interval_seconds': 0.25, 'sampled_aggregate_guard_not_a_kernel_quota': True, 'selected_cpu': 4, 'term_grace_seconds': 5.0, 'tmp_minimum_bytes': 262144000, 'workspace_minimum_bytes': 33554432}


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


def initial_prefix(plan):
    return dict(schema=COUNTER_SCHEMA,planned_entries=plan["totals"]["entries"],
        phase="INITIAL",attempts=0,returns=0,raw_records=0,verified=0,source_checks=0,
        verified_successes=0,verified_refusals=0,
        verified_dispositions=dict.fromkeys(DISPOSITIONS,0),last_entry=None)


def validate_prefix(prefix,plan,*,complete=False):
    assert type(prefix)is dict and set(prefix)==set(initial_prefix(plan))
    assert prefix["schema"]==COUNTER_SCHEMA and prefix["planned_entries"]==plan["totals"]["entries"]
    for name in ("planned_entries","attempts","returns","raw_records","verified","source_checks",
                 "verified_successes","verified_refusals"):
        assert type(prefix[name])is int and prefix[name]>=0
    a,r,w,v=(prefix[name]for name in ("attempts","returns","raw_records","verified"))
    assert 0<=v<=w<=r<=a<=plan["totals"]["entries"] and a-v<=1
    phase=prefix["phase"]
    assert phase in ("INITIAL","ATTEMPT","RETURN","RAW","VERIFIED","DONE")
    if phase=="INITIAL":assert (a,r,w,v,prefix["last_entry"])==(0,0,0,0,None)
    elif phase=="ATTEMPT":assert (a,r,w)==(v+1,v,v)
    elif phase=="RETURN":assert (a,r,w)==(v+1,v+1,v)
    elif phase=="RAW":assert (a,r,w)==(v+1,v+1,v+1)
    else:assert a==r==w==v
    if phase!="INITIAL":assert prefix["last_entry"]==a-1
    assert a+v<=prefix["source_checks"]<=a+v+1
    assert prefix["verified_successes"]==sum(row["expected_return"]==0 for row in plan["calls"][:v])
    assert prefix["verified_refusals"]==v-prefix["verified_successes"]
    assert prefix["verified_dispositions"]=={
        kind:sum(row["disposition"]==kind for row in plan["calls"][:v])for kind in DISPOSITIONS}
    if complete or phase=="DONE":
        assert phase=="DONE" and a==r==w==v==plan["totals"]["entries"]
        assert prefix["source_checks"]==2*v
        assert prefix["verified_successes"]==plan["totals"]["successes"]
        assert prefix["verified_refusals"]==plan["totals"]["refusals"]
        assert prefix["verified_dispositions"]==plan["totals"]["dispositions"]
    return prefix


def three_identity(path):
    return {k:v for k,v in identity(path).items() if k != "git_blob"}


def verify_bound_inputs(plan):
    """Check complete immutable input bytes, saved native inputs and source ASTs."""
    for row in plan["fixed_inputs"].values():
        assert identity(row["path"])==row,row["path"]
    frozen=json.loads(FROZEN.read_bytes())
    review=json.loads(Path(plan["fixed_inputs"]["root_binding_review"]["path"]).read_bytes())
    manifest=json.loads(MANIFEST.read_bytes())
    assert manifest["schema"]=="heptakernel.witness299.controller-inputs.v1"
    assert frozen["schema"]=="heptakernel.dispatch-witness-host299-native-binding.v1"
    assert frozen["native_binding_status"]=="ACTUAL_VERIFIED_NATIVE_REPORT"
    assert frozen["native_build_schema"]=="heptakernel.validation-dispatch-witness298-native.v1"
    assert frozen["host_inventory_or_run_authorized"] is True
    assert frozen["separate_bounded_controller_review_and_unique_root_launch_required"] is True
    assert frozen["execution_authorized_by_preparation_agent"] is False
    assert review["status"]=="SOURCE_AND_ACTUAL298_BINDING_REVIEWED"
    assert review["separate_bounded_controller_review_and_root_launch_required"] is True
    assert (review["planned_entries"],review["planned_allocations"])==(185,483)
    assert review["fixed_workspace_gate_bytes"]==32*1024**2
    assert review["fixed_tmp_gate_bytes"]==250*1024**2
    for key in manifest["frozen_identity_fields"]:
        row=frozen[key]
        assert three_identity(row["path"])==row,key
    assert {"host","native_report","durable_native_report","shared_library","python","objdump",
        "source_manifest","retained_model_archive","ordinary_cases_plan","actual298_controller_report",
        "actual298_independent_peer","actual298_after_verify_archive","root_source_binding_review"}.issubset(manifest["frozen_identity_fields"])
    assert three_identity(sys.executable)==frozen["python"]
    assert frozen["host"]==three_identity(HOST)==review["host"]
    critical=frozen["critical_before_import"]
    assert critical==manifest["critical_before_import"]
    assert len({row["path"]for row in critical})==len(critical)
    for row in critical:assert three_identity(row["path"])==row,row["path"]
    assert len(frozen["original_compiler_files"])==8
    for row in frozen["original_compiler_files"]:
        path=Path(row["path"]);assert path.is_file()and not path.is_symlink()
        assert three_identity(path)=={k:row[k]for k in ("path","bytes","sha256")}
        assert oct(stat.S_IMODE(path.stat().st_mode))==row["mode"]
    assert identity(manifest["compiler_report"]["path"])==manifest["compiler_report"]
    compiler=json.loads(Path(manifest["compiler_report"]["path"]).read_bytes())
    assert compiler["source_inputs"]==manifest["compiler_source_inputs"]
    assert len(compiler["source_inputs"])==27
    for name,digest in compiler["source_inputs"].items():
        assert identity(ROOT/name)["sha256"]==digest,name
    original=json.loads(Path(frozen["source_manifest"]["path"]).read_bytes())
    assert original["schema"]=="heptakernel.dispatch-witness298.build-input-manifest.v1"
    rows=original["sources"];assert len(rows)==103
    assert set(str(ROOT/name)for name in rows).issubset(row["path"]for row in critical)
    paths=list(ROOT.rglob("*"));assert not any(path.is_symlink()for path in paths)
    assert {str(path.relative_to(ROOT))for path in paths if path.is_file()}==set(rows)
    native_path=Path(frozen["native_report"]["path"])
    assert native_path==NATIVE_REPORT and identity(native_path)==plan["fixed_inputs"]["native_report"]
    native=json.loads(native_path.read_bytes());assert native["status"]=="COMPILED"
    assert native["schema"]==frozen["native_build_schema"]
    assert native_path.read_bytes()==Path(frozen["durable_native_report"]["path"]).read_bytes()
    assert set(native["source_inputs"])==set(rows)
    for name,row in rows.items():
        current,saved=ROOT/name,native_path.parent/"inputs"/name
        assert not current.is_symlink()and not saved.is_symlink()
        raw=current.read_bytes();assert raw==saved.read_bytes(),name
        assert len(raw)==row["bytes"]==native["source_inputs"][name]["bytes"]
        assert hashlib.sha256(raw).hexdigest()==row["sha256"]==native["source_inputs"][name]["sha256"]
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["git_blob"]
        assert stat.S_IMODE(current.stat().st_mode)==row["mode"],name
    asts=native["source_check"]["fresh_critical_ASTs"]
    assert asts==manifest["critical_ASTs"]==original["critical_ASTs"]and len(asts)==9
    for name,digest in asts.items():
        parsed=ast.dump(ast.parse((ROOT/name).read_bytes()),include_attributes=False).encode()
        assert hashlib.sha256(parsed).hexdigest()==digest,name
    host_ast=hashlib.sha256(ast.dump(ast.parse(HOST.read_bytes()),include_attributes=False).encode()).hexdigest()
    assert host_ast==frozen["host_ast_sha256"]==manifest["host_AST"]
    native_files=manifest["native_outputs"]
    paths=list(native_path.parent.rglob("*"));assert not any(path.is_symlink()for path in paths)
    assert {str(path.relative_to(native_path.parent))for path in paths if path.is_file()}==set(native_files)
    assert type(frozen["actual298_native_output_count"])is int
    assert len(native_files)==frozen["actual298_native_output_count"]>0
    with tarfile.open(frozen["actual298_after_verify_archive"]["path"],"r:xz")as archive:
        entries=archive.getmembers()
        assert len(entries)==len({m.name for m in entries})==len(native_files)
        assert {m.name for m in entries}==set(native_files)
        for member in entries:
            assert member.isfile()and not member.issym()and not member.islnk()
            path=native_path.parent/member.name;row=native_files[member.name]
            raw=archive.extractfile(member).read();assert raw==path.read_bytes(),member.name
            assert len(raw)==row["bytes"]==member.size
            assert hashlib.sha256(raw).hexdigest()==row["sha256"]
            assert stat.S_IMODE(member.mode)==stat.S_IMODE(path.stat().st_mode)==row["mode"]
    assert (native["object_count"],native["record_count"],native["external_relocations"],
        native["export_count"],native["metadata_bytes"])==(6,22,13,14,7232)
    required=native["stack"]["required_stack_bytes"]
    assert type(required)is int and 0<required<=65536
    assert required==frozen["actual298_required_stack_bytes"]==plan["actual_native_stack_requirement_bytes"]
    assert required==plan["limits"]["actual_native_stack_requirement_bytes"]
    assert required==max(row["required_stack_bytes"]for row in native["stack"]["exports"].values())
    assert native["stack"]["fixed_stack_bytes"]==frozen["fixed_stack_bytes"]==65536
    assert len(native["stack"]["exports"])==14
    for row in native["stack"]["exports"].values():
        assert row["with_one_call_return_bytes"]==row["export_stack_bytes"]+8
        assert row["required_stack_bytes"]==3*row["with_one_call_return_bytes"]+4096<=65536
    assert (native["completed_component_source_pairs"],native["completed_component_compiles"])==(6,12)
    assert native["compiler_invocation_total"]is None
    assert native["subject_entry_calls"]==native["direct_provider_entry_calls"]==native["host_entries"]==0
    return dict(current_sources=103,saved_sources=103,fresh_critical_ASTs=9,fresh_external_host_ASTs=1,
        original_compiler_files=8,original_compiler_inputs=27,original_native_outputs=len(native_files),
        original_native_archive_full_bytes_and_modes_equal=True,actual_native_required_stack_bytes=required,
        fixed_stack_bytes=65536,project_imports_by_outer_check=0,whole_checkout_claimed=False)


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


def partial_facts(model):
    """Keep memory-report and last-durable facts separate; missing counters never imply zero."""
    result = dict(status="UNKNOWN",reported_memory_facts=None,persisted_facts=None,
        subject_entries_total=None,persisted_returns_are_a_prefix_not_a_total=True,originals={},errors=[])
    if model is None:
        result["reason"] = "No completed inventory plan"
        return result
    for role,path in (("host_report",OUTPUT/"report.json"),("counters",OUTPUT/"counters.json")):
        try:
            if not path.is_file():
                continue
            result["originals"][role] = identity(path)
            value = json.loads(path.read_bytes())
            facts = value.get("actual_facts") if role == "host_report" else value
            if facts is None:
                continue
            validate_prefix(facts,model)
            result["reported_memory_facts" if role == "host_report" else "persisted_facts"] = facts
        except BaseException as error:
            result["errors"].append(dict(role=role,error=repr(error)))
    if result["reported_memory_facts"] is not None:
        result["status"] = "ORIGINAL_HOST_REPORTED_FACTS_AND_DURABLE_PREFIX"
        result["subject_entries_total"] = result["reported_memory_facts"]["returns"]
        result["host_reported_count_is_not_host_qualification"] = True
    elif result["persisted_facts"] is not None:
        result["status"] = "ORIGINAL_DURABLE_PREFIX_TOTAL_UNKNOWN"
    return result


def validate_inventory(answer,expected):
    """Validate cold fixed-source expectations; these are not native observations."""
    assert answer["status"] == "SOURCE_ONLY_INVENTORY"
    assert answer["subject_entries"] == answer["additional_object_compiles"] == 0
    model = answer["plan"]
    assert model["schema"] == "heptakernel.dispatch-witness-cold-record-campaign299.v1"
    assert model["totals"] == expected
    assert len(model["calls"]) == expected["entries"] == 185
    assert len(model["roots"]) == expected["allocations"] == 483
    assert model["new_oracle_calls"] == 0 and model["fixed_source_baseline_only"] is True
    assert model["expected_values_frozen_before_subject_entries"] is True
    assert model["numeric_seed_policy"] == "FIRST_PUBLIC_WORK_PAIR_IS_SUPPLIED_DATA_LATER_HISTORY_ROWS_CONTINUE_ACTUAL_BYTES"
    assert model["owner_never_refreshed"] is model["work_never_refreshed"] is model["input_never_refreshed"] is True
    assert model["owner_role_means_entire_public800"] is True
    indices = list(range(143))+list(range(151,193))
    assert model["selected_model_indices"] == indices
    assert model["excluded_synthetic_reply_indices"] == [143,144]
    assert model["excluded_shape_indices"] == list(range(145,151))
    assert len(model["numeric_seeded_state_indices"]) == len(set(model["numeric_seeded_state_indices"])) == 149
    assert len(model["histories"]) == 6
    assert not set(indices) & set(model["excluded_synthetic_reply_indices"])
    assert not set(indices) & set(model["excluded_shape_indices"])
    assert sorted(indices+model["excluded_synthetic_reply_indices"]+model["excluded_shape_indices"]) == list(range(193))
    assert model["private2328_is_not_public_ABI"] is True
    assert model["all2216_private_tail_bytes_preserved"] is model["private_stage112_may_change"] is True
    assert model["actual_EOI_execution_or_qualification_claimed"] is False and model["actual_EOI_calls"] == 0
    assert model["indirect_provider_call_counts_not_measured"] is True
    assert model["model_provider_counts_are_not_native_counts"] is True
    assert model["retained_model_sha256"] == "e896ec4e69fcb2ce9da10aa8f8438c145c54d4e0455ef93e4231cd025b00dccb"
    assert sum(call["expected_return"] == 0 for call in model["calls"]) == expected["successes"] == 58
    assert all(type(call["expected_return"]) is int and 0 <= call["expected_return"] < 1<<64 for call in model["calls"])
    assert expected["operation_counts"] == {"observe":185}
    assert all(call["operation"] == "observe" for call in model["calls"])
    state = {name:root["initial_hex"] for name,root in model["roots"].items()}
    uses = {name:0 for name in model["roots"]}
    histories = {}; history_pairs = {}
    private_refusals = stage_changes = public_changes = 0
    provider_reaches = provider_refusals = local_refusals = 0
    for index,call in enumerate(model["calls"]):
        assert call["index"] == index and len(call["roots"]) == len(set(call["roots"])) == 3
        assert call["model_index"] == indices[index]
        assert call["export"] == ENTRY_EXPORTS[call["operation"]]
        assert call["actual_EOI_execution_claimed"] is False
        assert type(call["numeric_seeded_state"]) is bool
        assert call["numeric_seeded_state"] == (call["model_index"] in model["numeric_seeded_state_indices"])
        assert call["category"] not in ("SHAPE_MODEL_ONLY","SYNTHETIC_PROVIDER_REPLY_ONLY")
        assert call["pre_refresh"] == call["before"]
        input_name,owner_name,work_name = call["roots"]
        for role,name in zip(("capsule","owner","work"),call["roots"],strict=True):
            root = model["roots"][name]
            assert root["id"] == name and root["role"] == role and root["bytes"] == ROLE_BYTES[role]
            assert len(bytes.fromhex(call["before"][name])) == ROLE_BYTES[role]
            assert len(bytes.fromhex(call["after"][name])) == ROLE_BYTES[role]
            assert call["before"][name] == state[name]
            state[name] = call["after"][name]
            uses[name] += 1
        assert call["before"][input_name] == call["after"][input_name] and uses[input_name] == 1
        owner_before,owner_after = (bytes.fromhex(call[key][owner_name])for key in ("before","after"))
        work_before,work_after = (bytes.fromhex(call[key][work_name])for key in ("before","after"))
        if call["expected_return"]:assert owner_before == owner_after
        assert owner_before[160:] == owner_after[160:]
        assert work_before[112:] == work_after[112:]
        reached = call["model_provider_reached"]
        assert type(reached) is bool and call["expected_provider_model_calls"] == int(reached)
        assert call["expected_no_provider_model_entry"] is (not reached)
        if reached:
            assert work_after[:112].hex() == call["expected_observation112_hex"]
            provider_reaches += 1
            provider_refusals += int(call["expected_return"] != 0)
        else:
            assert work_before == work_after and call["expected_observation112_hex"] is None
            assert call["expected_return"] != 0
            local_refusals += 1
        changed = call["expected_return"] != 0 and work_before != work_after
        assert changed is call["expected_private_changed_on_refusal"]
        assert (work_before[:112] != work_after[:112]) is call["expected_stage_changed"]
        assert (owner_before != owner_after) is call["expected_public_changed"]
        private_refusals += changed
        stage_changes += int(work_before[:112] != work_after[:112])
        public_changes += int(owner_before != owner_after)
        if call["history"] is not None:
            name = call["history"]
            pair = (owner_name,work_name)
            if name in history_pairs:assert history_pairs[name] == pair
            else:history_pairs[name] = pair
            histories.setdefault(name,[]).append(call["model_index"])
    assert state == model["final_payloads"]
    assert all(uses.values()) and sum(uses.values()) == expected["root_uses"] == 555
    assert sum(count-1 for count in uses.values()) == expected["reused_root_uses"] == 72
    assert private_refusals == expected["private_changed_refusal_poststates"] == 14
    assert stage_changes == expected["stage_changed_poststates"] == 60
    assert public_changes == expected["public_changed_poststates"] == 37
    assert provider_reaches == expected["original_model_provider_reaches"] == 72
    assert provider_refusals == expected["original_model_provider_refusals"] == 14
    assert local_refusals == expected["original_model_local_refusals"] == 113
    assert set(histories) == set(model["histories"])
    assert sum(map(len,histories.values())) == expected["history_entries"] == 42
    assert len(set(history_pairs.values())) == len(histories) == 6
    for name,history_indices in histories.items():
        history = model["histories"][name]
        assert history["model_indices"] == history_indices and history["entries"] == len(history_indices)
        assert history["first_model_index"] == history_indices[0] and history["original_model_history_name"] == name
        assert history["native_EOI_execution"] is history["synthetic_return_controls_used"] is False
    return model


def validate_host(answer,model,expected):
    path = OUTPUT/"report.json"
    host = json.loads(path.read_bytes())
    facts = json.loads((OUTPUT/"counters.json").read_bytes())
    assert host["schema"] == "heptakernel.local-dispatch-witness-host299.v1"
    assert host["status"] == answer["status"] == "PASS"
    assert host["totals"] == expected and json.loads((OUTPUT/"campaign.json").read_bytes()) == model
    assert host["actual_facts"] == facts == answer["actual_facts"]
    validate_prefix(facts,model,complete=True)
    assert host["subject_entry_calls"] == answer["subject_entry_calls"] == facts["returns"] == 185
    assert answer["original_host_report"] == three_identity(path)
    assert host["host"] == three_identity(HOST) and host["host_freeze"] == three_identity(FROZEN)
    assert host["python"] == three_identity(sys.executable)
    assert host["native_report"] == three_identity(NATIVE_REPORT)
    assert host["native_report_saved"] == three_identity(OUTPUT/"native-report.original.json")
    assert NATIVE_REPORT.read_bytes() == (OUTPUT/"native-report.original.json").read_bytes()
    assert len((OUTPUT/"observations.jsonl").read_bytes().splitlines()) == 185
    assert len((OUTPUT/"journal.jsonl").read_bytes().splitlines()) == 740
    assert host["additional_object_compiles"] == host["additional_prelink_gate_calls"] == 0
    assert host["direct_provider_entry_calls"] == 0 and host["indirect_provider_entry_calls"] is None
    assert host["indirect_provider_call_counts_measured"] is False
    assert host["source_check"]["native_sources"]["current_source_count"] == 103
    assert host["source_check"]["native_sources"]["current_and_saved_bytes_equal"] is True
    assert len(host["source_check"]["native_sources"]["fresh_critical_ASTs"]) == 9
    assert host["source_check"]["external_host_current_and_saved_equal"] is True
    assert host["source_check"]["original_298_saved_inputs_equal"] is True
    assert host["audit"]["mode"] == "host" and host["audit"]["subject_library_loads"] == 1
    assert host["audit"]["readonly_decoder_processes"] == 2 and not host["audit"]["rejected_events"]
    assert host["native_library_loaded"] is host["host_runtime_qualified"] is host["all_roots_retained_to_final_readback"] is True
    assert host["actual_kernel_task_accounting_sampled"] is host["actual_group_membership_sampled"] is False
    assert host["actual_lifecycle_or_reap_ownership_qualified"] is host["syscall_complete"] is False
    assert host["full_linux_acceptance"] == "HOLD"
    assert host["actual_clock_capture_or_issuance_qualified"] is False
    assert host["actual_EOI_execution_or_qualification_claimed"] is False and host["actual_EOI_calls"] == 0
    assert host["actual_scheduler_events_qualified"] is False and host["actual_dispatcher_calls"] == 0
    assert host["work_public_bytes"] == 0
    assert host["private2328_comparison"] == "FIXED_SOURCE_BASELINE_OBSERVATION_NOT_PUBLIC_ABI"
    assert host["private_stage_range"] == [0,112] and host["private_provider_tail_range"] == [112,2328]
    for key in ("private_stage_may_change","all2216_tail_bytes_preservation_required",
        "local_refusal_preserves_all2328_work_bytes","normal_nonzero_preserves_entire_public800",
        "owner_role_means_entire_public800","every_capsule_is_supplied_numeric_data"):
        assert host[key] is True,key
    assert host["shape_only_cases_excluded"] == 6 and host["synthetic_provider_reply_cases_excluded"] == 2
    assert host["frozen_completed_model_records_reused_without_oracle_execution"] is True
    assert host["abstract_fixture_private_bytes_used_as_native_expectations"] is False
    assert host["new_model_runs"] == 0 and host["provider_control_objects_used"] is False
    assert host["user_memory_access"] is host["protected_pointers_tested"] is host["fault_behavior_qualified"] is False
    assert host["owner_refresh_permitted"] is host["work_refresh_permitted"] is host["input_refresh_permitted"] is False
    verified = host["verification"]
    assert verified == answer["verification"] and verified["status"] == "PASS"
    for actual,wanted in (("observed_entries","entries"),("observed_successes","successes"),
        ("observed_refusals","refusals"),("continuous_owner_reuses","continuous_owner_reuses"),
        ("continuous_work_reuses","continuous_work_reuses"),("operation_counts","operation_counts"),
        ("status_counts","status_counts"),("dispositions","dispositions"),("journal_records","journal_records"),
        ("input_refreshes","input_refreshes"),
        ("observed_refusal_private_changed_public800_preserved","private_changed_refusal_poststates"),
        ("observed_private_stage112_changed","stage_changed_poststates"),
        ("observed_public800_changed","public_changed_poststates")):
        assert verified[actual] == expected[wanted],actual
    for key in ("full_original_buffers_and_canaries","global_actual_root_continuity","every_input_root_used_once",
        "owner_never_refreshed","work_never_refreshed","full_current_and_saved_inputs",
        "expected_values_reloaded_from_frozen_records","all2216_tail_bytes_unchanged",
        "all_public_bytes_preserved_on_normal_nonzero","selected_reference_local_refusal_work_unchanged"):
        assert verified[key] is True,key
    assert verified["new_oracle_calls"] == 0
    assert verified["private2328_comparison"] == "FIXED_SOURCE_BASELINE_OBSERVATION_NOT_PUBLIC_ABI"
    assert verified["source_reference_counts"] == {key:expected[key] for key in (
        "original_model_provider_reaches","original_model_provider_refusals","original_model_local_refusals")}
    assert verified["indirect_provider_entry_calls"] is None and verified["indirect_provider_call_counts_measured"] is False
    ownership = host["ownership"]
    assert ownership["allocations"] == 483 and ownership["guard_bytes_each_side"] == 64
    for key in ("all_live_allocations_disjoint","exact_logical_lengths","role_bound_allocations","operation_specific_input_lengths"):
        assert ownership[key] is True,key
    for key in ("input_refresh_permitted","owner_refresh_permitted","work_refresh_permitted"):
        assert ownership[key] is False,key
    return host,facts


def main():
    global NATIVE_REPORT
    if sys.flags.optimize or not __debug__:
        raise RuntimeError("Dispatch-witness controller requires unoptimized Python")
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not sys.flags.optimize and __debug__ and sys.version_info[:2] == (3,12)
    assert len(sys.argv) == 1,"No alternate execution mode"
    plan_id = identity(PLAN)
    plan = json.loads(PLAN.read_bytes())
    NATIVE_REPORT = Path(plan["native_report_path"]).resolve(strict=True)
    assert type(plan["actual_native_stack_requirement_bytes"]) is int
    assert 0 < plan["actual_native_stack_requirement_bytes"] <= 65536
    assert identity(__file__) == plan["driver"] and identity(MANIFEST) == plan["fixed_inputs"]["input_manifest"]
    assert plan["execution_key"] == KEY and plan["output"] == str(OUTPUT)
    assert plan["selected_cpu"] == 4
    assert plan["runtime_directory"] == str(HERE) and plan["root_source"] == str(ROOT)
    assert plan["preparation_status"] == "SOURCE_ONLY_PROPOSAL_NOT_EXECUTED"
    phases = [
        dict(label="inventory",timeout_seconds=120,argv=[sys.executable,"-I","-S","-B",str(HOST),"--inventory"]),
        dict(label="host",timeout_seconds=1200,argv=[sys.executable,"-I","-S","-B",str(HOST),"--output",str(OUTPUT)]),
        dict(label="saved",timeout_seconds=600,argv=[sys.executable,"-I","-S","-B",str(HOST),"--verify-only",str(OUTPUT/"report.json")])]
    assert plan["phases"] == phases and plan["limits"] == dict(FIXED_LIMITS,
        actual_native_stack_requirement_bytes=plan["actual_native_stack_requirement_bytes"])
    approval_path = SOURCE_DIR/"launch-review.json"
    approval_id = identity(approval_path)
    approval = json.loads(approval_path.read_bytes())
    assert approval["status"] == "SOURCE_REVIEW_PASS_EXECUTION_AUTHORIZED" and approval["reviewer"] == "/root"
    for key,value in dict(driver=plan["driver"],plan=plan_id,execution_key=KEY,
        host=plan["fixed_inputs"]["host"],host_freeze=plan["fixed_inputs"]["host_freeze"],
        root_binding_review=plan["fixed_inputs"]["root_binding_review"],input_manifest=plan["fixed_inputs"]["input_manifest"],
        authorized_phases=["inventory","host","saved"],maximum_subject_entries=185).items():
        assert approval[key] == value,key
    assert not HERE.exists() and not OUTPUT.parent.exists(),"Unique attempt only; UNKNOWN never permits retry"
    HERE.mkdir(exist_ok=False)
    started = time.monotonic()
    report = dict(schema="heptakernel.witness299.bounded-controller.v1",execution_key=KEY,status="PREFLIGHT",
        plan=plan_id,approval=approval_id,output=str(OUTPUT),
        phases=[dict(spec,status="NOT_STARTED")for spec in phases],resource_limits=plan["limits"],
        expected_inventory=plan["expected_inventory"],expected_inventory_is_cold_data_not_actual_native=True,
        actual_subject_entries=None,actual_facts=None,actual_host_audit=None,actual_saved_audit=None,
        inventory_native_entries=None,saved_phase_actual_subject_entries=None,saved_phase_subject_library_loads=None,
        actual_new_object_compiles=None,actual_direct_provider_entries=None,indirect_provider_entries=None,
        indirect_provider_counts_measured=False,full_linux_acceptance="HOLD",
        frozen_source_and_previous_UNKNOWN_records_unchanged=True,retention_attempts=[])
    model = None
    original_host_bytes = None
    commands = OUTPUT.parent/"commands"
    report["raw_command_directory"] = str(commands)
    report["command_durability"] = "FULL_ARCHIVE_AFTER_CONFIRMED_PHASE_TERMINAL"
    active_guard = [None]
    def save():
        report["elapsed_seconds"] = time.monotonic()-started
        write_json(HERE/"report.json",report)
        # execute_phase calls save after Popen. Start monitoring only then:
        # no monitor thread exists during Popen's inherited preexec_fn.
        watch = active_guard[0]
        if watch is not None and watch.phase.get("pid") is not None and not watch.started:
            watch.start()
    def check():
        assert identity(PLAN) == plan_id and identity(__file__) == plan["driver"]
        assert identity(approval_path) == approval_id
        return verify_bound_inputs(plan)
    def disk_observation():
        return dict(workspace_available_bytes=shutil.disk_usage(WORKSPACE).free,
            tmp_available_bytes=shutil.disk_usage("/tmp").free,
            workspace_minimum_bytes=32*1024**2,tmp_minimum_bytes=250*1024**2,
            observed_monotonic=time.monotonic())
    try:
        write_json(HERE/"attempt-claimed.json",dict(execution_key=KEY,plan=plan_id,
            approval=approval_id,pid=os.getpid(),status="PREFLIGHT_NO_CHILD_STARTED"))
        save()
        report["preflight_inputs"] = check()
        allowed = sorted(os.sched_getaffinity(0))
        assert 4 in allowed and not any(name.startswith("HEPTA")for name in os.environ)
        report["environment"] = dict(uname=list(os.uname()),python_version=sys.version,
            allowed_cpus=allowed,selected_cpu=4,parent_nice=os.getpriority(os.PRIO_PROCESS,0))
        initial = disk_observation()
        report["initial_disk_observation"] = initial
        save()
        assert initial["workspace_available_bytes"] >= 32*1024**2,initial
        assert initial["tmp_available_bytes"] >= 250*1024**2,initial
        OUTPUT.parent.mkdir(parents=True,exist_ok=False)
        commands.mkdir(exist_ok=False)
        write_json(HERE/"execution-started.json",dict(execution_key=KEY,plan=plan_id,
            pid=os.getpid(),monotonic=time.monotonic(),output=str(OUTPUT)))
        report["status"] = "RUNNING"
        save()
        for index,spec in enumerate(phases):
            phase = report["phases"][index]
            phase["inputs_before"] = check()
            if spec["label"] == "host":
                assert model is not None and report["inventory_retention"]
                assert not OUTPUT.exists()
            if spec["label"] == "saved":
                assert report["after_host_retention"] and report["host_commands_retention"]
                assert (OUTPUT/"report.json").read_bytes() == original_host_bytes
                assert identity(OUTPUT/"report.json") == report["host_original_report"]
            seconds = spec["timeout_seconds"]
            def child_limits():
                os.nice(15)
                os.sched_setaffinity(0,{4})
                resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
                resource.setrlimit(resource.RLIMIT_CPU,(seconds+30,seconds+35))
                resource.setrlimit(resource.RLIMIT_FSIZE,(FIXED_LIMITS["raw_per_file_bytes"],FIXED_LIMITS["raw_per_file_bytes"]))
                resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            observed = disk_observation()
            phase["prelaunch_disk_observation"] = observed
            save()
            assert observed["workspace_available_bytes"] >= 32*1024**2,observed
            assert observed["tmp_available_bytes"] >= 250*1024**2,observed
            watch = OutputBudget(phase,[commands,OUTPUT],FIXED_LIMITS)
            active_guard[0] = watch
            phase_error = None
            try:
                execute_phase(spec,phase,commands,save,child_limits)
            except BaseException as error:
                phase_error = error
            finally:
                try:
                    phase["output_budget_observation"] = watch.finish()
                    for suffix in (".stdout",".stderr",".exit"):
                        original = commands/(spec["label"]+suffix)
                        if original.is_file():
                            with original.open("rb") as stream:
                                os.fsync(stream.fileno())
                except BaseException as evidence_error:
                    phase["post_terminal_evidence_error"] = repr(evidence_error)
                    if phase_error is None:
                        phase_error = evidence_error
                finally:
                    active_guard[0] = None
            # Retain complete terminal streams before stdout semantics or
            # propagation of the original phase exception.
            stable_commands = (phase.get("pid") is None or
                phase.get("termination",{}).get("status") == "TERMINAL_CONFIRMED")
            if stable_commands:
                try:
                    command_receipt = retain_bounded(
                        "after-"+spec["label"]+"-commands",commands,FIXED_LIMITS,report)
                    phase["terminal_command_retention"] = command_receipt
                    command_key = {"inventory":"inventory_retention",
                        "host":"host_commands_retention","saved":"saved_commands_retention"}[spec["label"]]
                    report[command_key] = command_receipt
                except BaseException as retention_error:
                    phase["terminal_command_retention_error"] = repr(retention_error)
                    if phase_error is None:
                        phase_error = retention_error
            else:
                phase["complete_command_retention_pending_unknown_group_terminal"] = True
                if phase_error is None:
                    phase_error = RuntimeError("No stable complete archive for an unknown process group")
            try:
                save()
            except BaseException as save_error:
                phase["terminal_phase_save_error"] = repr(save_error)
                if phase_error is None:
                    phase_error = save_error
            if phase_error is not None:
                raise phase_error
            assert phase["output_budget_observation"]["violation"] is None
            assert not phase["output_budget_observation"]["errors"]
            assert (commands/(spec["label"]+".stderr")).read_bytes() == b""
            answer = json.loads((commands/(spec["label"]+".stdout")).read_bytes())
            if spec["label"] == "inventory":
                model = validate_inventory(answer,plan["expected_inventory"])
                report["inventory_native_entries"] = 0
                report["model_inventory"] = dict(source_stdout=identity(commands/"inventory.stdout"),
                    totals=model["totals"],counts_are_plan_not_actual_native=True,new_oracle_calls=0)
            elif spec["label"] == "host":
                host,facts = validate_host(answer,model,plan["expected_inventory"])
                report["actual_subject_entries"] = facts["returns"]
                report["actual_facts"] = facts
                report["actual_host_audit"] = host["audit"]
                report["actual_new_object_compiles"] = host["additional_object_compiles"]
                report["actual_direct_provider_entries"] = host["direct_provider_entry_calls"]
                report["host_verification"] = host["verification"]
                original_host_bytes = (OUTPUT/"report.json").read_bytes()
                report["host_original_report"] = identity(OUTPUT/"report.json")
                report["after_host_retention"] = retain_bounded("after-host",OUTPUT,FIXED_LIMITS,report)
            else:
                assert answer["status"] == "SAVED_VERIFIED"
                assert answer["saved_phase_subject_entries"] == answer["saved_phase_subject_library_loads"] == 0
                assert answer["additional_object_compiles"] == answer["actual_kernel_task_accounting_calls"] == 0
                assert answer["original_host_actual_entries"] == report["actual_subject_entries"] == 185
                assert answer["original_actual_facts"] == report["actual_facts"]
                assert answer["verification"] == report["host_verification"]
                assert answer["original_host_report"] == three_identity(OUTPUT/"report.json")
                assert answer["audit"]["mode"] == "saved" and answer["audit"]["subject_library_loads"] == 0
                assert answer["audit"]["readonly_decoder_processes"] == 2 and not answer["audit"]["rejected_events"]
                assert answer["indirect_provider_entry_calls"] is None
                assert answer["indirect_provider_call_counts_measured"] is answer["syscall_complete"] is False
                assert answer["full_linux_acceptance"] == "HOLD"
                assert (OUTPUT/"report.json").read_bytes() == original_host_bytes
                assert identity(OUTPUT/"report.json") == report["host_original_report"]
                report["actual_saved_audit"] = answer["audit"]
                report["saved_phase_actual_subject_entries"] = 0
                report["saved_phase_subject_library_loads"] = 0
                report["after_saved_original_report"] = identity(OUTPUT/"report.json")
                report["after_saved_retention"] = retain_bounded("after-saved",OUTPUT,FIXED_LIMITS,report)
            phase["inputs_after"] = check()
            phase["validated_stdout_status"] = answer["status"]
            save()
        report["final_inputs"] = check()
        report.update(status="DISPATCH_WITNESS_HOST_AND_INDEPENDENT_SAVED_VERIFIED",
            original_native_report_unchanged=True,original_host_report_unchanged_by_saved=True,
            host_runtime_qualified=True,additional_prelink_gate_calls=0,
            actual_kernel_membership_lifecycle_or_syscall_qualified=False)
    except BaseException as error:
        report["status"] = ("UNKNOWN" if any(phase.get("pid") is not None and
            phase.get("termination",{}).get("status") != "TERMINAL_CONFIRMED" for phase in report["phases"]) else "FAIL")
        report["error"] = repr(error)
        report["traceback"] = traceback.format_exc()
        try:
            report["partial_original_facts"] = partial_facts(model)
            if report["status"] == "UNKNOWN":
                report["partial_original_facts"]["subject_entries_total"] = None
                report["partial_original_facts"]["process_may_still_be_running"] = True
        except BaseException as count_error:
            report["partial_original_facts"] = dict(status="UNKNOWN",subject_entries_total=None,error=repr(count_error))
        if report["status"] != "UNKNOWN":
            for label,root in (("failure-output",OUTPUT),("failure-commands",commands)):
                if root.is_dir():
                    try:
                        report[label+"_retention"] = retain_bounded(label,root,FIXED_LIMITS,report)
                    except BaseException as retention_error:
                        report[label+"_retention_error"] = repr(retention_error)
        else:
            report["complete_retention_pending_unknown_group_terminal"] = True
    finally:
        try:
            save()
        except BaseException as error:
            report["status"] = "UNKNOWN" if report["status"] == "UNKNOWN" else "EVIDENCE_WRITE_FAILURE"
            print(json.dumps(dict(status=report["status"],error=repr(error),execution_key=KEY,
                report_not_saved=True,actual_subject_entries=report["actual_subject_entries"])),file=sys.stderr)
            return 1
    print(json.dumps(dict(status=report["status"],report=str(HERE/"report.json"),
        elapsed_seconds=report["elapsed_seconds"],actual_subject_entries=report["actual_subject_entries"],
        full_linux_acceptance="HOLD"),sort_keys=True))
    return 0 if report["status"] == "DISPATCH_WITNESS_HOST_AND_INDEPENDENT_SAVED_VERIFIED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
