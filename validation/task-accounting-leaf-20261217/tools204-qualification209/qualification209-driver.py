#!/usr/bin/env python3
"""One separately reviewed five-phase ordinary accounting leaf qualification; never auto-retry."""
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
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Qualification209 requires assertions")
HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
ROOT = HERE / "source-root"
EXECUTION = Path("/tmp/heptakernel-284970-accounting-qualification209/execution01")
PREPARED = EXECUTION / "prepared"
NATIVE = EXECUTION / "native"
HOST = EXECUTION / "host"
OUTPUT = EXECUTION
PLAN = HERE / "plan.json"
PREFLIGHT = HERE / "readonly-preflight.json"
MANIFEST = HERE / "source-manifest.json"
LAUNCH_REVIEW = HERE / "launch-review.json"
KEY = "heptakernel-284970-accounting-qualification209-execution01"
SUCCESS = "PREPARE_BUILD_NATIVE_HOST_AND_SAVED_VERIFIED"
COUNTER_SCHEMA = "heptakernel.task-accounting-leaf-fact-prefix.v1"
PHASE_CAPS = (300, 1200, 300, 900, 300)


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


def project_identity(path):
    return {key: value for key, value in identity(path).items() if key != "git_blob"}


def expected_phases(basis):
    python = basis["python"]["path"]
    host = str(ROOT / "tests/test_task_accounting_leaf.py")
    builder = str(ROOT / "tests/task_accounting_leaf_build_support.py")
    core = basis["original_compiler_files"][0]["path"]
    directory = str(Path(basis["disjoint_report"]["path"]).parent)
    prefix = [python, "-I", "-S", "-B"]
    arguments = (
        ("prepare", [host, "--prepare-only", "--output", str(PREPARED)]),
        ("build", [builder, "--core-compiler", core,
                   "--disjoint-compiler-dir", directory, "--output", str(NATIVE)]),
        ("native-verify", [builder, "--verify-only", str(NATIVE / "report.json")]),
        ("host", [host, "--native-report", str(NATIVE / "report.json"), "--output", str(HOST)]),
        ("saved", [host, "--verify-only", str(HOST / "report.json")]),
    )
    return [dict(label=label, argv=prefix + args, timeout_seconds=seconds)
            for (label, args), seconds in zip(arguments, PHASE_CAPS, strict=True)]


def check_retained(receipt_identity):
    assert identity(receipt_identity["path"]) == receipt_identity
    receipt = json.loads(Path(receipt_identity["path"]).read_bytes())
    root = Path(receipt["original_root"])
    assert root in (PREPARED, NATIVE, HOST)
    assert receipt["full_bytes_read_back"] is True
    assert receipt["report_paths_not_rewritten"] is True
    assert identity(receipt["archive"]["path"]) == receipt["archive"]
    assert not any(path.is_symlink() for path in root.rglob("*"))
    actual = {str(path.relative_to(root)): identity(path)
              for path in sorted(root.rglob("*")) if path.is_file()}
    assert actual == receipt["files"]
    return dict(root=str(root), original_file_count=len(actual),
                all_original_bytes_unchanged=True, archive=receipt["archive"])


def check_component_inputs(output, rows, source_files):
    assert type(rows) is dict and rows
    assert set(rows).issubset(source_files)
    for name, row in rows.items():
        relative = Path(name)
        assert not relative.is_absolute() and ".." not in relative.parts
        assert relative.as_posix() == name
        source = ROOT / relative
        saved = output / "inputs" / relative
        assert not source.is_symlink() and not saved.is_symlink()
        assert source.resolve().is_relative_to(ROOT)
        assert saved.resolve().is_relative_to(output)
        assert row == project_identity(source)
        assert source.read_bytes() == saved.read_bytes()
    return dict(actual_dependency_files=len(rows),
                actual_tool_dependency_files=sum(name.startswith("tools/") for name in rows),
                current_and_saved_complete_bytes_equal=True,
                available_superset_not_counted_as_dependency_closure=True)


def validate_counter(prefix, campaign, complete=False):
    """Check the accounting194 fact protocol without importing any project module."""
    fields = {"schema", "planned_entries", "phase", "attempts", "returns",
              "raw_records", "verified", "source_checks", "verified_successes",
              "verified_refusals", "verified_dispositions", "verified_operations", "last_entry"}
    dispositions = ("success", "invalid", "stale", "closed", "exhausted")
    operations = ("init", "apply", "snapshot")
    assert type(prefix) is dict and set(prefix) == fields
    assert prefix["schema"] == COUNTER_SCHEMA
    assert prefix["planned_entries"] == campaign["totals"]["entries"]
    for key in ("planned_entries", "attempts", "returns", "raw_records", "verified",
                "source_checks", "verified_successes", "verified_refusals"):
        assert type(prefix[key]) is int and prefix[key] >= 0
    a, r, w, v = (prefix[key] for key in ("attempts", "returns", "raw_records", "verified"))
    assert 0 <= v <= w <= r <= a <= prefix["planned_entries"] and a - v <= 1
    phase = prefix["phase"]
    assert phase in ("INITIAL", "ATTEMPT", "RETURN", "RAW", "VERIFIED", "DONE")
    if phase == "INITIAL":
        assert (a, r, w, v, prefix["last_entry"]) == (0, 0, 0, 0, None)
    elif phase == "ATTEMPT":
        assert (a, r, w) == (v + 1, v, v)
    elif phase == "RETURN":
        assert (a, r, w) == (v + 1, v + 1, v)
    elif phase == "RAW":
        assert (a, r, w) == (v + 1, v + 1, v + 1)
    else:
        assert a == r == w == v
    if phase != "INITIAL":
        assert type(prefix["last_entry"]) is int and prefix["last_entry"] == a - 1
    assert a + v <= prefix["source_checks"] <= a + v + 1
    verified_calls = campaign["calls"][:v]
    successes = sum(call["expected_return"] == 0 for call in verified_calls)
    refusals = v - successes
    assert (prefix["verified_successes"], prefix["verified_refusals"]) == (successes, refusals)
    for field, names, call_field in (("verified_dispositions", dispositions, "disposition"),
                                      ("verified_operations", operations, "operation")):
        assert type(prefix[field]) is dict and set(prefix[field]) == set(names)
        assert all(type(value) is int and value >= 0 for value in prefix[field].values())
        assert prefix[field] == {
            name: sum(call[call_field] == name for call in verified_calls) for name in names}
    if complete or phase == "DONE":
        assert phase == "DONE" and a == r == w == v == campaign["totals"]["entries"]
        assert prefix["source_checks"] == 2 * v
        assert (successes, refusals) == (campaign["totals"]["successes"], campaign["totals"]["refusals"])
        assert prefix["verified_dispositions"] == campaign["totals"]["dispositions"]
        assert prefix["verified_operations"] == campaign["totals"]["operations"]
    return prefix


def partial_host_counter():
    """Retain observed original prefix bytes; no counter never becomes zero."""
    path = HOST / "counters.json"
    result = dict(state="UNKNOWN", counts=None, original=None,
                  semantics="Last persisted prefix, never substituted for complete execution")
    try:
        if not path.is_file():
            result["reason"] = "Original counter absent"
            return result
        raw = path.read_bytes()
        result["original"] = dict(path=str(path), bytes=len(raw),
            sha256=hashlib.sha256(raw).hexdigest(),
            git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
        saved = HERE / "last-observed-host-counters.original.json"
        with saved.open("xb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        assert saved.read_bytes() == raw
        result["durable_original"] = identity(saved)
    except OSError as error:
        result["reason"] = repr(error)
        result["counter_io_outcome"] = "ORIGINAL_COUNTER_UNREADABLE_OR_RETENTION_FAILED"
        return result
    try:
        campaign = json.loads((HOST / "campaign.json").read_bytes())
        prefix = validate_counter(json.loads(raw), campaign)
    except OSError as error:
        result.update(state="UNKNOWN", reason=repr(error), counter_io_outcome="CAMPAIGN_UNREADABLE")
        return result
    except (AssertionError, ValueError, TypeError, KeyError) as error:
        result.update(state="INVALID", reason=repr(error))
        return result
    result.update(state="LAST_OBSERVED_PERSISTED_PREFIX", counts=prefix,
                  subject_terminal_result="UNKNOWN_UNTIL_COMPLETE_REPORT_VERIFIED")
    return result


def read_json(path):
    return json.loads(Path(path).read_bytes())


def main():
    global OUTPUT
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.version_info[:2] == (3, 12)
    assert not (HERE / "execution-started.json").exists()
    assert not (HERE / "report.json").exists()
    assert not (HERE / "commands").exists()
    plan_id = identity(PLAN)
    plan = read_json(PLAN)
    preflight = read_json(PREFLIGHT)
    basis = preflight["actual_readonly_observations"]
    manifest = read_json(MANIFEST)
    assert plan["execution_key"] == KEY and plan["state"] == "NOT_STARTED"
    assert plan["driver"] == identity(__file__)
    assert plan["source_manifest"] == identity(MANIFEST)
    assert plan["readonly_preflight"] == identity(PREFLIGHT)
    assert plan["execution_root"] == str(EXECUTION)
    assert plan["phases"] == expected_phases(basis)
    assert plan["phases"] == preflight["proposed_argv"]
    assert plan["selected_cpu"] == 3
    assert manifest["source_overlay_not_a_git_tree"] is True
    assert manifest["whole_checkout_claimed"] is False
    assert plan["source_basis"] == preflight["source_basis"]
    assert not EXECUTION.parent.exists()
    launch_id = identity(LAUNCH_REVIEW)
    launch = read_json(LAUNCH_REVIEW)
    assert launch["status"] == "SOURCE_REVIEW_PASS_EXECUTION_AUTHORIZED"
    assert launch["reviewer"] == "/root"
    assert launch["driver"] == plan["driver"] and launch["plan"] == plan_id
    assert launch["source_manifest"] == plan["source_manifest"]
    assert launch["source_freeze204"] == plan["source_freeze204"]
    source_review_id = launch["source_review204"]
    assert identity(source_review_id["path"]) == source_review_id
    review = read_json(source_review_id["path"])
    assert launch["execution_key"] == KEY
    assert review["status"] == "SOURCE_REVIEW_PASS"
    assert review["blocking_findings"] == [] and review["blocking_findings_count"] == 0
    assert review["all_source_bytes_match"] is True
    assert review["source_freeze204"] == plan["source_freeze204"]
    reference_campaign = read_json(plan["expected_campaign"]["path"])
    assert identity(plan["expected_campaign"]["path"]) == plan["expected_campaign"]
    source_files = {row["path"]: row for row in manifest["files"]}
    assert len(source_files) == len(manifest["files"]) == manifest["available_source_count"]
    original_disjoint_report = Path(basis["disjoint_report"]["path"]).read_bytes()
    started = time.monotonic()
    report = dict(schema="heptakernel.local-accounting-qualification209.v1",
        execution_key=KEY, status="PREFLIGHT", plan=plan_id, launch_review=launch_id,
        source_basis=plan["source_basis"], source_review204=source_review_id,
        source_freeze204=plan["source_freeze204"],
        full_linux_acceptance="HOLD", new_qualification_not_inherited_from191_194=True,
        old126_not_executed=True, old_formatter_UNKNOWN_unchanged=True,
        GitHub_runs_not_replaced=True, actual_subject_entries=None, actual_facts=None,
        compiler_invocation_total=None, completed_build_counts=None,
        saved_phase_subject_entries=None, saved_phase_subject_library_loads=None,
        actual_dependency_count=None, available_source_count=len(source_files),
        expected_inventory=plan["expected_inventory"],
        expected_graph=plan["expected_graph"], expected_is_not_actual=True,
        phases=[dict(**spec, status="NOT_STARTED", outer_evidence_checks="NOT_STARTED") for spec in plan["phases"]])
    retained = {}

    def save():
        report["elapsed_seconds"] = time.monotonic() - started
        write_json(HERE / "report.json", report)

    def check_inputs():
        assert identity(PLAN) == plan_id and identity(__file__) == plan["driver"]
        assert identity(PREFLIGHT) == plan["readonly_preflight"]
        assert identity(MANIFEST) == plan["source_manifest"]
        assert identity(LAUNCH_REVIEW) == launch_id
        assert identity(source_review_id["path"]) == source_review_id
        assert identity(plan["source_freeze204"]["path"]) == plan["source_freeze204"]
        for row in preflight["immutable_reference_files"]:
            assert identity(row["path"]) == row
        assert not any(path.is_symlink() for path in ROOT.rglob("*"))
        actual_paths = {str(path.relative_to(ROOT)) for path in ROOT.rglob("*") if path.is_file()}
        assert actual_paths == set(source_files)
        assert "tests/validate_accounting_build191.py" not in actual_paths
        for name, row in source_files.items():
            path = ROOT / name
            assert path.resolve().is_relative_to(ROOT)
            actual = identity(path)
            assert all(actual[key] == row[key] for key in ("bytes", "sha256", "git_blob")), name
            assert oct(stat.S_IMODE(path.stat().st_mode)) == row["mode"]
            origin = Path(row["origin"]["source"])
            assert path.read_bytes() == origin.read_bytes()
        for row in basis["original_compiler_files"]:
            actual = identity(row["path"])
            assert all(actual[key] == row[key] for key in actual)
            assert oct(stat.S_IMODE(Path(row["path"]).stat().st_mode)) == row["mode"]
        assert Path(basis["disjoint_report"]["path"]).read_bytes() == original_disjoint_report
        report_sources = json.loads(original_disjoint_report)["source_inputs"]
        assert len(report_sources) == preflight["disjoint_report_source_count"]
        for name, digest in report_sources.items():
            assert identity(ROOT / name)["sha256"] == digest, name
        assert identity(sys.executable) == basis["python"]
        for row in basis["host_tools"].values():
            assert identity(row["path"]) == row
        for retained_id in retained.values():
            check_retained(retained_id)
        return dict(available_sources=len(source_files),
            original_compiler_files=len(basis["original_compiler_files"]),
            original_disjoint_report_sources=len(report_sources),
            original_disjoint_report_unchanged=True,
            all_original_source_and_reference_bytes_unchanged=True,
            dependency_count_taken_only_from_actual_phase_report=True)

    def retain(root, label):
        global OUTPUT
        OUTPUT = root
        receipt_id = retain_output(label)
        retained[str(root)] = receipt_id
        report.setdefault("retentions", {})[label] = receipt_id
        return receipt_id

    try:
        report["preflight_inputs"] = check_inputs()
        assert not any(name.startswith("HEPTA") for name in os.environ)
        allowed = sorted(os.sched_getaffinity(0))
        cpu = plan["selected_cpu"]
        assert cpu in allowed
        report["environment"] = dict(uname=list(os.uname()), python_version=sys.version,
            allowed_cpus=allowed, selected_cpu=cpu,
            tmp_available_bytes=shutil.disk_usage("/tmp").free,
            durable_available_bytes=shutil.disk_usage(HERE).free)
        assert report["environment"]["tmp_available_bytes"] >= 250 * 1024**2
        assert report["environment"]["durable_available_bytes"] >= 32 * 1024**2
        report["resource_limits"] = dict(cpu_count=1, address_space_bytes_per_child=2 * 1024**3,
            child_nice_increment=15, aggregate_cgroup_limit_not_claimed=True,
            tmp_minimum_available_bytes=250 * 1024**2,
            durable_minimum_available_bytes=32 * 1024**2,
            phase_wall_seconds=list(PHASE_CAPS), cpu_soft_grace_seconds=30,
            cpu_hard_grace_seconds=35, termination_grace_seconds=5, kill_confirmation_seconds=5,
            hard_whole_campaign_deadline_not_claimed=True)
        EXECUTION.mkdir(parents=True, exist_ok=False)
        commands = HERE / "commands"
        commands.mkdir(exist_ok=False)
        write_json(HERE / "execution-started.json", dict(execution_key=KEY, plan=plan_id,
            launch_review=launch_id, pid=os.getpid(), monotonic=time.monotonic(),
            execution_root=str(EXECUTION)))
        report["status"] = "RUNNING"
        save()
        prepared = native = host = campaign = None
        for index, spec in enumerate(plan["phases"]):
            check_inputs()
            seconds = spec["timeout_seconds"]
            def child_limits():
                os.nice(15)
                os.sched_setaffinity(0, {cpu})
                resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
                resource.setrlimit(resource.RLIMIT_CPU, (seconds + 30, seconds + 35))
            phase = report["phases"][index]
            phase["outer_evidence_checks"] = "PENDING"
            execute_phase(spec, phase, commands, save, child_limits)
            answer = json.loads((commands / (spec["label"] + ".stdout")).read_bytes())
            phase["original_stdout_json"] = answer
            assert (commands / (spec["label"] + ".stderr")).read_bytes() == b""
            if spec["label"] == "prepare":
                prepared = read_json(PREPARED / "report.json")
                campaign = read_json(PREPARED / "campaign.json")
                assert prepared["schema"] == "heptakernel.task-accounting-leaf-host.v1"
                assert prepared["status"] == answer["status"] == "PREPARED"
                assert prepared["model_only"] is answer["model_only"] is True
                assert prepared["native_library_loaded"] is False
                assert prepared["host_runtime_qualified"] is False
                assert prepared["subject_entry_calls"] == answer["subject_entry_calls"] == 0
                assert answer["compiler_executions"] == 0
                assert prepared["native_report"] is prepared["native_report_saved"] is None
                assert prepared["audit"]["mode"] == "prepare"
                assert prepared["audit"]["subject_library_loads"] == 0
                assert prepared["audit"]["readonly_decoder_processes"] == 0
                assert prepared["audit"]["rejected_events"] == []
                assert prepared["phase_inputs"]["original_compiler_files"] == 0
                assert prepared["phase_inputs"]["original_native_report_bound"] is False
                assert prepared["phase_inputs"]["original_native_report_unchanged"] is None
                assert campaign["schema"] == "heptakernel.task-accounting-leaf-owned-campaign.v1"
                assert campaign["totals"] == prepared["totals"] == answer["planned_inventory"]
                assert prepared["totals"] == plan["expected_inventory"]
                for field in ("roots", "calls", "totals", "final_payloads"):
                    assert campaign[field] == reference_campaign[field], field
                facts = validate_counter(prepared["actual_facts"], campaign)
                assert facts == answer["actual_facts"] and facts["phase"] == "INITIAL"
                phase["actual_prepare_subject_entries"] = 0
                phase["model_inventory_not_actual_execution"] = prepared["totals"]
                phase["input_binding"] = check_component_inputs(PREPARED, prepared["source_inputs"], source_files)
                assert prepared["source_check"] == answer["source_check"]
                assert prepared["source_check"]["original_native_saved_inputs_equal"] is None
                assert prepared["source_check"]["host_current_and_saved_equal"] is True
                assert prepared["source_check"]["component_sources"]["current_source_count"] == len(prepared["source_inputs"])
                assert prepared["source_check"]["available_sources"]["component_source_count"] == len(prepared["source_inputs"])
                critical = prepared["source_check"]["component_sources"]["fresh_critical_ASTs"]
                assert set(critical) == {"tests/task_accounting_leaf_build_support.py", "tests/task_accounting_leaf_oracle.py"}
                assert type(prepared["source_check"]["host_AST"]) is str
                report["actual_dependency_count"] = len(prepared["source_inputs"])
                report["prepared_original_report"] = identity(PREPARED / "report.json")
                retain(PREPARED, "after-prepare")
            elif spec["label"] == "build":
                native = read_json(NATIVE / "report.json")
                assert native["schema"] == "heptakernel.task-accounting-leaf-native.v1"
                assert native["status"] == answer["status"] == "COMPILED"
                assert native["source_inputs"] == prepared["source_inputs"]
                assert native["source_check"] == prepared["source_check"]["component_sources"]
                assert native["binding"] == prepared["binding"]
                phase["input_binding"] = check_component_inputs(NATIVE, native["source_inputs"], source_files)
                gate = native["graph"]["prelink"]
                actual_graph = dict(objects=native["object_count"], abi_records=gate["records"],
                    relocations=gate["relocations"], exports=native["export_count"],
                    metadata_bytes=native["native_text_binding"]["metadata"]["bytes"])
                assert actual_graph == plan["expected_graph"]
                assert gate["objects"] == actual_graph["objects"]
                assert (native["record_count"], native["external_relocations"], native["metadata_bytes"]) == (3, 0, 992)
                assert native["completed_component_source_pairs"] == 1
                assert native["completed_component_compiles"] == 2
                assert native["compiler_invocation_total"] is None
                assert native["subject_entry_calls"] == 0
                assert native["host_runtime_qualified"] is False
                assert native["graph"]["linked"]["native_observations"] == []
                assert native["native_admission_gate_executed"] is True
                assert native["stack"]["required_stack_bytes"] <= native["stack"]["fixed_stack_bytes"] == 65536
                assert answer["required_stack_bytes"] == native["stack"]["required_stack_bytes"]
                report["actual_graph"] = dict(actual_graph,
                    required_stack_bytes=native["stack"]["required_stack_bytes"],
                    fixed_stack_bytes=native["stack"]["fixed_stack_bytes"])
                report["completed_build_counts"] = {
                    key: native[key] for key in ("completed_component_source_pairs", "completed_component_compiles")}
                report["native_tool_activity_executed"] = True
                phase["subject_entries"] = 0
                report["native_original_report"] = identity(NATIVE / "report.json")
                retain(NATIVE, "after-build")
            elif spec["label"] == "native-verify":
                assert answer["status"] == "NATIVE_REPORT_VERIFIED"
                assert (answer["objects"], answer["records"], answer["exports"],
                        answer["relocations"], answer["metadata_bytes"]) == (1, 3, 3, 0, 992)
                assert answer["required_stack_bytes"] == report["actual_graph"]["required_stack_bytes"]
                assert identity(NATIVE / "report.json") == report["native_original_report"]
                assert read_json(NATIVE / "report.json") == native
                phase["subject_entries"] = 0
                phase["original_native_report_unchanged"] = True
                check_retained(retained[str(NATIVE)])
                retain(NATIVE, "after-native-verify")
            elif spec["label"] == "host":
                host = read_json(HOST / "report.json")
                assert host["schema"] == "heptakernel.task-accounting-leaf-host.v1"
                assert host["status"] == answer["status"] == "PASS"
                assert host["model_only"] is False
                assert host["source_inputs"] == prepared["source_inputs"] == native["source_inputs"]
                phase["input_binding"] = check_component_inputs(HOST, host["source_inputs"], source_files)
                assert host["source_check"]["component_sources"] == native["source_check"]
                assert host["source_check"]["host_AST"] == prepared["source_check"]["host_AST"]
                assert host["source_check"]["original_native_saved_inputs_equal"] is True
                assert host["binding"] == native["binding"]
                assert host["native_report"] == project_identity(NATIVE / "report.json")
                assert host["phase_inputs"]["original_compiler_files"] == 8
                assert host["phase_inputs"]["original_native_report_unchanged"] is True
                assert (HOST / "native-report.original.json").read_bytes() == (NATIVE / "report.json").read_bytes()
                assert (HOST / "campaign.json").read_bytes() == (PREPARED / "campaign.json").read_bytes()
                assert host["totals"] == plan["expected_inventory"]
                facts = validate_counter(host["actual_facts"], campaign, complete=True)
                assert facts == answer["actual_facts"] == read_json(HOST / "counters.json")
                n = plan["expected_inventory"]["entries"]
                assert host["subject_entry_calls"] == answer["subject_entry_calls"] == facts["returns"] == n
                assert len((HOST / "observations.jsonl").read_bytes().splitlines()) == n
                assert len((HOST / "journal.jsonl").read_bytes().splitlines()) == 4 * n
                assert host["audit"]["mode"] == "host" and host["audit"]["subject_library_loads"] == 1
                assert not host["audit"]["rejected_events"]
                assert host["host_runtime_qualified"] is True and host["native_library_loaded"] is True
                assert host["all_roots_retained_to_final_readback"] is True
                assert host["ownership"] == dict(allocations=plan["expected_inventory"]["allocations"],
                    all_live_allocations_disjoint=True, guard_bytes_each_side=64, exact_logical_lengths=True)
                assert host["syscall_complete"] is False
                assert host["actual_accounting_syscall_calls"] == host["actual_kernel_accounting_events"] == 0
                assert host["resource_formatter_subject_calls"] == host["cpu_adjustment_subject_calls"] == 0
                assert host["additional_object_compiles"] == host["additional_prelink_gate_calls"] == 0
                verification = host["verification"]
                assert verification == answer["verification"]
                assert verification["status"] == "PASS"
                for field, total in (("observed_entries", "entries"), ("observed_successes", "successes"),
                        ("observed_refusals", "refusals"), ("reused_state_uses", "reused_state_uses"),
                        ("reused_snapshot_output_uses", "reused_snapshot_output_uses"),
                        ("input_refreshes", "input_refreshes"), ("journal_records", "journal_records"),
                        ("operations", "operations"), ("dispositions", "dispositions")):
                    assert verification[field] == plan["expected_inventory"][total]
                for field in ("full_u64_return_values_and_fields", "global_root_continuity",
                              "full_original_buffers_and_canaries", "full_current_and_saved_inputs",
                              "all_expected_values_recomputed"):
                    assert verification[field] is True
                assert verification["numeric_counter_wrap_fields"] >= 9
                assert verification["successful_seal_events"] >= 3
                assert verification["successful_snapshots"] > 0
                assert verification["per_task_io_byte_observations"] == {
                    "live_replay_then_seal:512_bytes_each": [512, 512],
                    "separate_leaf_256_0:projection": [256, 256],
                    "separate_leaf_256_1:projection": [256, 256]}
                assert verification["io_block_projection_is_integer_reasoning_only"] is True
                assert verification["resource_formatter_subject_calls"] == verification["real_kernel_sampling_calls"] == 0
                report["actual_subject_entries"] = n
                report["actual_facts"] = facts
                report["actual_accounting_observations"] = verification
                report["host_original_report"] = identity(HOST / "report.json")
                assert identity(NATIVE / "report.json") == report["native_original_report"]
                retain(HOST, "after-host")
            elif spec["label"] == "saved":
                assert answer["status"] == "SAVED_VERIFIED"
                assert answer["saved_phase_subject_entries"] == answer["saved_phase_subject_library_loads"] == 0
                assert answer["additional_object_compiles"] == 0
                assert answer["original_host_actual_entries"] == report["actual_subject_entries"]
                assert answer["original_actual_facts"] == report["actual_facts"]
                assert answer["verification"] == host["verification"]
                assert answer["audit"]["mode"] == "saved"
                assert answer["audit"]["subject_library_loads"] == 0 and not answer["audit"]["rejected_events"]
                assert identity(HOST / "report.json") == report["host_original_report"]
                assert identity(NATIVE / "report.json") == report["native_original_report"]
                report["saved_phase_subject_entries"] = 0
                report["saved_phase_subject_library_loads"] = 0
                phase["original_host_report_unchanged"] = True
                check_retained(retained[str(HOST)])
                retain(HOST, "after-saved")
            else:
                raise AssertionError("Unexpected frozen phase")
            phase["outer_evidence_checks"] = "PASS"
            phase["inputs_after"] = check_inputs()
            save()
        report["final_inputs"] = check_inputs()
        report.update(status=SUCCESS, host_runtime_qualified=True,
            original_native_report_unchanged=True, original_host_report_unchanged=True,
            scope="Supplied per-task numeric events, ordinary owned config64/event136/state160/current40/sample96 only; no real kernel acquisition or syscall qualification",
            aggregate_process_cpu_or_cgroup_budget_not_claimed=True)
    except BaseException as error:
        report["status"] = ("UNKNOWN" if any(phase.get("pid") is not None and
            phase.get("termination", {}).get("status") != "TERMINAL_CONFIRMED"
            for phase in report["phases"]) else "FAIL")
        for phase in report["phases"]:
            if phase["outer_evidence_checks"] == "PENDING":
                phase["outer_evidence_checks"] = "UNKNOWN" if phase.get("status") == "UNKNOWN" else "FAIL"
        report["error"] = repr(error)
        report["traceback"] = traceback.format_exc()
        try:
            report["last_observed_host_counter"] = partial_host_counter()
        except BaseException as counter_error:
            report["last_observed_host_counter"] = dict(state="UNKNOWN", counts=None, error=repr(counter_error))
        if report["status"] != "UNKNOWN":
            for name, root in (("prepared", PREPARED), ("native", NATIVE), ("host", HOST)):
                if root.is_dir():
                    try:
                        retain(root, "failure-" + name)
                    except BaseException as retention_error:
                        report.setdefault("failure_retention_errors", []).append(dict(root=str(root), error=repr(retention_error)))
        else:
            report["unstable_outputs_not_archived_as_terminal"] = True
    finally:
        try:
            save()
        except BaseException as final_error:
            previous_status = report["status"]
            report["status"] = "UNKNOWN" if previous_status == "UNKNOWN" else "EVIDENCE_WRITE_FAILURE"
            report["final_evidence_error"] = repr(final_error)
            report["status_before_final_write_failure"] = previous_status
    print(json.dumps(dict(status=report["status"], report=str(HERE / "report.json"),
        elapsed_seconds=report.get("elapsed_seconds"), actual_subject_entries=report["actual_subject_entries"],
        actual_dependency_count=report["actual_dependency_count"], full_linux_acceptance="HOLD",
        final_evidence_error=report.get("final_evidence_error")), sort_keys=True))
    return 0 if report["status"] == SUCCESS else 1


if __name__ == "__main__":
    raise SystemExit(main())

