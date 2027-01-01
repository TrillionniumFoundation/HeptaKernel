#!/usr/bin/env python3
"""Harness-only probes of exact AST-extracted helpers; no HIA module or compiler."""
import ast
import ctypes as C
import gzip
import hashlib
import json
import os
import resource
from pathlib import Path
import select
import signal
import sys
import time
from types import SimpleNamespace

resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_AS,(128*1024*1024,128*1024*1024))
resource.setrlimit(resource.RLIMIT_CPU,(20,20))
ROOT=Path(__file__).resolve().parent
HOST=ROOT/'tests/test_disk_init_shared_config_v2_native.py'
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import test_disk_init_shared_config_v2 as reference
if not __debug__ or sys.flags.optimize:raise SystemExit('assertions required')
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
metadata=SimpleNamespace(sha=sha,identity=identity,
    EXPORT='python_callback_adapter',PROVIDER='python_callback_provider')
selected={'expected','arm','Journal','Buffer','record','execute_observed','Trace','invoke',
          'driver_edit','Guard','protected_specs','protected','reconcile_journals',
          'arm_parent_death','SupervisorInterrupted','supervise'}
constant_names={'SCHEMA','JOURNAL_SCHEMA','SIZES','EXPORTS','MAX','DEADLINE','CAMPAIGN_DEADLINE','PROCESS_GUARD'}
tree=ast.parse(HOST.read_bytes(),filename=str(HOST));nodes=[]
for node in tree.body:
    if isinstance(node,(ast.FunctionDef,ast.ClassDef)) and node.name in selected:nodes.append(node)
    elif isinstance(node,ast.Assign) and any(isinstance(target,ast.Name) and target.id in constant_names for target in node.targets):
        nodes.append(node)
assert {node.name for node in nodes if isinstance(node,(ast.FunctionDef,ast.ClassDef))}==selected
g=dict(C=C,gzip=gzip,json=json,os=os,Path=Path,signal=signal,sys=sys,time=time,
       build=metadata,reference=reference,__name__='isolated_journal_helpers')
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(HOST),'exec'),g)
OUT=Path(sys.argv[1]).resolve() if len(sys.argv)==2 else ROOT/'boundary-results';OUT.mkdir()
libc=C.CDLL(None,use_errno=True)
libc.prctl.argtypes=[C.c_int,C.c_ulong,C.c_ulong,C.c_ulong,C.c_ulong];libc.prctl.restype=C.c_int
assert libc.prctl(36,1,0,0,0)==0,C.get_errno()  # Test controller reaps its orphaned fixtures.
observations=[]
def check(name,callback):
    available=int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemAvailable:')))
    assert available>=512*1024,('resource gate',available)
    start=time.monotonic();row=callback();observations.append(dict(id=name,status='PASS',seconds=time.monotonic()-start,**row))
    (OUT/'progress.json').write_text(json.dumps(dict(status='RUNNING',completed=observations,hia_subject_calls=0),indent=2,sort_keys=True)+'\n')
def setup(name):
    work=OUT/name;work.mkdir()
    journal=g['Journal'](work/'journals/ordinary.jsonl',
        dict(scope='HARNESS_ONLY_PYTHON_CALLBACK',hia_subject_calls=0))
    trace=g['Trace'](work/'boundary.jsonl.gz',journal)
    buffers=[g['Buffer'](raw) for raw in reference.fixture(phase=7)]
    return work,journal,trace,buffers
def ledger(work):return g['reconcile_journals'](work/'journals')
def counters(row):
    return {name:row[name] for name in ('attempted_before_call_markers','known_returns',
        'completed_observations','failed_observations','unknown_attempt_outcomes',
        'returned_without_terminal_observation','accounting_complete')}
def expect_counts(row,values):
    actual=tuple(row[name] for name in ('attempted_before_call_markers','known_returns',
        'completed_observations','failed_observations','unknown_attempt_outcomes',
        'returned_without_terminal_observation'))
    assert actual==values,(actual,values)

def direct(mode):
    work,journal,trace,buffers=setup(mode)
    def callback(*args):
        if mode=='callback-exception':raise RuntimeError('synthetic callback exception')
        if mode=='bad-canary':C.c_ubyte.from_address(buffers[0].pointer+buffers[0].length).value=0
        if mode=='changed-refusal-root':C.c_ubyte.from_address(buffers[0].pointer+1000).value=0x55
        return reference.EBUSY
    if mode=='observation-exception':
        original=buffers[0].observe;visits=[0]
        def observe():
            visits[0]+=1
            if visits[0]==2:raise RuntimeError('synthetic post-return observation exception')
            return original()
        buffers[0].observe=observe
    error=None
    try:g['invoke'](trace,callback,'adapter',mode,buffers)
    except (AssertionError,RuntimeError) as caught:error=repr(caught)
    trace.close();saved=ledger(work)
    if mode=='normal':
        assert error is None;expect_counts(saved,(1,1,1,0,0,0))
    elif mode=='callback-exception':
        assert error;expect_counts(saved,(1,0,0,0,1,0))
    elif mode in ('bad-canary','observation-exception'):
        assert error;expect_counts(saved,(1,1,0,1,0,0))
        row=json.loads(gzip.decompress((work/'boundary.jsonl.gz').read_bytes()))
        assert row['return_u64']==str(reference.EBUSY)
        if mode=='bad-canary':
            assert row['all_roots_readable'] and row['root_observations'][0]['right_canary_hex'].startswith('00')
        else:assert row['after'][0] is None and row['after'][1:]!=[None,None]
    else:
        assert error;expect_counts(saved,(1,1,1,0,0,0))
        assert len(saved['semantic_relation_failures'])==1
    return dict(counters=counters(saved),caught=error)
for mode in ('normal','callback-exception','bad-canary','changed-refusal-root','observation-exception'):
    check(mode,lambda mode=mode:direct(mode))

def partial_line():
    work,journal,trace,buffers=setup('partial-line')
    g['invoke'](trace,lambda *args:reference.EBUSY,'adapter','partial-line',buffers);trace.close()
    with journal.path.open('ab',buffering=0) as stream:
        stream.write(b'{"sequence":');os.fsync(stream.fileno())
    saved=ledger(work);expect_counts(saved,(1,1,1,0,0,0))
    assert saved['additional_unparsed_outcomes_possible'] and not saved['accounting_complete']
    assert saved['problems'][0]['kind']=='incomplete_or_oversize_line'
    return dict(counters=counters(saved),problem=saved['problems'])
check('partial-line',partial_line)

def incomplete_gzip():
    work,journal,trace,buffers=setup('incomplete-gzip')
    g['invoke'](trace,lambda *args:reference.EBUSY,'adapter','incomplete-gzip',buffers);trace.close()
    trace.path.write_bytes(trace.path.read_bytes()[:-6])
    rejected=False
    try:gzip.decompress(trace.path.read_bytes())
    except (EOFError,OSError):rejected=True
    assert rejected
    saved=ledger(work);expect_counts(saved,(1,1,1,0,0,0))
    assert saved['accounting_complete']
    return dict(counters=counters(saved),gzip_incomplete=True)
check('incomplete-gzip',incomplete_gzip)

def protected_case(mode):
    work,journal,trace,buffers=setup('protected-'+mode)
    old_specs=g['protected_specs'];old_guard=g['Guard']
    g['protected_specs']=lambda:[dict(id='one-refusal',null=False,before=reference.fixture(phase=7),
                                      declared=(65600,8,32),edge='end')]
    def callback(*args):
        if mode=='signal':os.kill(os.getpid(),signal.SIGKILL)
        return reference.EBUSY
    g['functions']=lambda module:(None,dict(adapter=callback,provider=callback))
    if mode=='observation-error':
        class BrokenGuard(old_guard):
            def observe(self):raise RuntimeError('synthetic guarded observer failure')
        g['Guard']=BrokenGuard
    error=None
    try:
        g['protected'](dict(library=dict(path='HARNESS_ONLY_PYTHON_CALLBACK',bytes=0,sha256=sha(b''))),
            trace,work/'children',(trace.raw.fileno(),))
    except AssertionError as caught:error=repr(caught)
    finally:
        g['protected_specs']=old_specs;g['Guard']=old_guard;g.pop('functions')
        trace.close()
    saved=ledger(work)
    if mode=='normal':
        assert error is None;expect_counts(saved,(2,2,2,0,0,0))
    elif mode=='signal':
        assert error;expect_counts(saved,(1,0,0,0,1,0));assert saved['child_failures'][0]['signal']==signal.SIGKILL
    else:
        assert error;expect_counts(saved,(1,1,0,1,0,0));assert saved['child_failures'][0]['exit_code']==1
    assert len(saved['artifacts'])==(3 if mode=='normal' else 2)
    return dict(counters=counters(saved),child_failures=len(saved['child_failures']),caught=error)
for mode in ('normal','signal','observation-error'):
    check('protected-'+mode,lambda mode=mode:protected_case(mode))

def worker_boundary(mode):
    work=OUT/mode;work.mkdir()
    def action():
        journal=g['Journal'](work/'journals/ordinary.jsonl',dict(scope='HARNESS_ONLY_PYTHON_CALLBACK'))
        trace=g['Trace'](work/'boundary.jsonl.gz',journal)
        buffers=[g['Buffer'](raw) for raw in reference.fixture(phase=7)]
        if mode=='signal-after-return':
            original=buffers[0].observe;visits=[0]
            def observe():
                visits[0]+=1
                if visits[0]==2:os.kill(os.getpid(),signal.SIGKILL)
                return original()
            buffers[0].observe=observe
        def callback(*args):
            if mode=='worker-kill':os.kill(os.getpid(),signal.SIGKILL)
            if mode=='worker-alarm':os.kill(os.getpid(),signal.SIGALRM)
            if mode=='worker-deadline':
                while True:time.sleep(0.02)
            return reference.EBUSY
        g['invoke'](trace,callback,'adapter',mode,buffers)
        trace.close();return 0
    outcome=g['supervise'](action,0.3 if mode=='worker-deadline' else 5)
    saved=ledger(work)
    if mode=='signal-after-return':expect_counts(saved,(1,1,0,0,0,1))
    else:expect_counts(saved,(1,0,0,0,1,0))
    assert outcome['signal']==(signal.SIGALRM if mode=='worker-alarm' else signal.SIGKILL)
    assert outcome['timed_out']==(mode=='worker-deadline')
    return dict(counters=counters(saved),outcome=outcome)
for mode in ('worker-kill','worker-alarm','signal-after-return','worker-deadline'):
    check(mode,lambda mode=mode:worker_boundary(mode))

def wait_json(path,seconds=5):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if path.is_file():
            try:return json.loads(path.read_bytes())
            except json.JSONDecodeError:pass
        time.sleep(0.01)
    raise AssertionError(('missing readiness',str(path)))

def pidfd_exited(descriptor,seconds=3):
    return bool(select.select([descriptor],[],[],seconds)[0])

def external_cancel(mode):
    work=OUT/mode;work.mkdir();controller=os.getpid();outer_group=os.getpgrp();observer=os.fork()
    if observer==0:
        g['arm_parent_death'](controller,outer_group)
        signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(20)
        # This is the test's outer run_stage fixture. Production supervise()
        # must inherit this group; it must not make another session/group.
        os.setsid()
        (work/'observer.json').write_text(json.dumps(dict(pid=os.getpid(),group=os.getpgrp())))
        def action():
            (work/'worker.json').write_text(json.dumps(dict(g['PROCESS_GUARD'])))
            parent_pid=os.getpid();parent_group=os.getpgrp()
            child=os.fork()
            if child==0:
                signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(10)
                guard=g['arm_parent_death'](parent_pid,parent_group)
                (work/'leaf.json').write_text(json.dumps(guard))
                while True:time.sleep(0.02)
            journal=g['Journal'](work/'journals/ordinary.jsonl',dict(scope='HARNESS_ONLY_CANCELLATION'))
            trace=g['Trace'](work/'boundary.jsonl.gz',journal)
            buffers=[g['Buffer'](raw) for raw in reference.fixture(phase=7)]
            def waiting(*args):
                (work/'attempt-ready.json').write_text('{}')
                while True:time.sleep(0.02)
            g['invoke'](trace,waiting,'adapter',mode,buffers)
            return 0
        try:
            outcome=g['supervise'](action,1.5 if mode=='tree-deadline' else 10)
            (work/'outcome.json').write_text(json.dumps(outcome))
            os._exit(0)
        except BaseException as error:
            (work/'outcome.json').write_text(json.dumps(dict(error=repr(error))))
            os._exit(1)
    descriptors=[];reaped=False
    try:
        observer_fd=os.pidfd_open(observer);descriptors.append(observer_fd)
        observed=wait_json(work/'observer.json');worker=wait_json(work/'worker.json')
        worker_fd=os.pidfd_open(worker['pid']);descriptors.append(worker_fd)
        leaf=wait_json(work/'leaf.json');leaf_fd=os.pidfd_open(leaf['pid']);descriptors.append(leaf_fd)
        wait_json(work/'attempt-ready.json')
        assert observed['pid']==observed['group']==observer and observer!=os.getpgrp()
        assert worker['parent_pid']==observer and worker['process_group']==observer
        assert leaf['parent_pid']==worker['pid'] and leaf['process_group']==observer
        assert worker['parent_death_signal']==leaf['parent_death_signal']==signal.SIGKILL
        if mode=='parent-term':signal.pidfd_send_signal(observer_fd,signal.SIGTERM)
        elif mode=='parent-kill':signal.pidfd_send_signal(observer_fd,signal.SIGKILL)
        elif mode=='outer-group-term':os.killpg(observer,signal.SIGTERM)
        elif mode=='outer-group-kill':os.killpg(observer,signal.SIGKILL)
        else:assert mode=='tree-deadline'
        assert all(pidfd_exited(descriptor) for descriptor in descriptors),(mode,'live descendant')
        waited,status=os.waitpid(observer,0);reaped=True;assert waited==observer
        reaped_children={}
        for child_pid in (worker['pid'],leaf['pid']):
            try:reaped_children[str(child_pid)]=os.waitpid(child_pid,0)[1]
            except ChildProcessError:reaped_children[str(child_pid)]='reaped by original parent'
        saved=ledger(work);expect_counts(saved,(1,0,0,0,1,0))
        outcome=wait_json(work/'outcome.json') if mode in ('parent-term','outer-group-term','tree-deadline') else None
        if mode=='tree-deadline':assert outcome['timed_out']
        return dict(counters=counters(saved),observer_wait_status=status,observer=observed,
                    worker=worker,protected_child=leaf,all_three_pidfds_signaled_exit=True,reaped_children=reaped_children,outcome=outcome)
    finally:
        if not reaped:
            try:os.killpg(observer,signal.SIGKILL)
            except ProcessLookupError:pass
        for descriptor in reversed(descriptors):
            try:signal.pidfd_send_signal(descriptor,signal.SIGKILL)
            except ProcessLookupError:pass
            os.close(descriptor)
        if not reaped:
            try:os.waitpid(observer,0)
            except ChildProcessError:pass
for mode in ('parent-term','parent-kill','outer-group-term','outer-group-kill','tree-deadline'):
    check(mode,lambda mode=mode:external_cancel(mode))

def parent_died_before_arm():
    work=OUT/'parent-died-before-arm';work.mkdir()
    controller=os.getpid();outer_group=os.getpgrp();observer=os.fork()
    if observer==0:
        g['arm_parent_death'](controller,outer_group)
        os.setsid();signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(10)
        parent_pid=os.getpid();group=os.getpgrp()
        child=os.fork()
        if child==0:
            signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(10)
            (work/'leaf-ready.json').write_text(json.dumps(dict(pid=os.getpid(),expected_parent=parent_pid)))
            deadline=time.monotonic()+5
            while not (work/'release').exists() and time.monotonic()<deadline:time.sleep(0.01)
            g['arm_parent_death'](parent_pid,group)
            (work/'unexpected-entry').write_text('guard returned after parent death')
            os._exit(0)
        (work/'observer-ready.json').write_text(json.dumps(dict(pid=os.getpid())))
        while True:time.sleep(0.02)
    parent_fd=os.pidfd_open(observer);leaf_fd=None;parent_reaped=False;leaf_reaped=False
    try:
        wait_json(work/'observer-ready.json');leaf=wait_json(work/'leaf-ready.json')
        leaf_fd=os.pidfd_open(leaf['pid'])
        signal.pidfd_send_signal(parent_fd,signal.SIGKILL)
        assert pidfd_exited(parent_fd)
        os.waitpid(observer,0);parent_reaped=True
        (work/'release').write_text('continue only after original parent died')
        assert pidfd_exited(leaf_fd)
        waited,status=os.waitpid(leaf['pid'],0);leaf_reaped=True
        assert waited==leaf['pid'] and os.WIFEXITED(status) and os.WEXITSTATUS(status)==125
        assert not (work/'unexpected-entry').exists()
        return dict(exit_code=125,post_guard_marker_absent=True,parent_died_before_prctl=True)
    finally:
        for descriptor in (leaf_fd,parent_fd):
            if descriptor is None:continue
            try:signal.pidfd_send_signal(descriptor,signal.SIGKILL)
            except ProcessLookupError:pass
            os.close(descriptor)
        if not parent_reaped:os.waitpid(observer,0)
        if leaf_fd is not None and not leaf_reaped:
            try:os.waitpid(leaf['pid'],0)
            except ChildProcessError:pass
check('parent-died-before-arm',parent_died_before_arm)

def ignored_sigchld():
    previous=signal.signal(signal.SIGCHLD,signal.SIG_IGN)
    try:
        outcome=g['supervise'](lambda:0,2)
        assert outcome['exited'] and outcome['exit_code']==0
        assert signal.getsignal(signal.SIGCHLD)==signal.SIG_IGN
    finally:signal.signal(signal.SIGCHLD,previous)
    return dict(outcome=outcome,original_ignored_disposition_restored=True)
check('inherited-ignored-sigchld',ignored_sigchld)

paths=[HOST,ROOT/'tests/disk_init_shared_config_v2_build_support.py',
       ROOT/'tests/test_disk_init_shared_config_v2.py',ROOT/'tools/author_disk_init_shared_config_v2.py',
       Path(__file__).resolve()]
report=dict(schema='heptakernel.shared-config-journal-harness-probes.v1',
    status='HARNESS_BOUNDARY_PASS',tests=len(observations),observations=observations,
    exact_ast_selected_helpers=sorted(selected),full_native_module_imported=False,
    test_scaffolding='Metadata hash/identity helpers and explicit Python callbacks only.',
    test_controller_is_subreaper=True,hia_subject_calls=0,hia_compilers=0,
    guest_executions=0,physical_backend_calls=0,
    source_inputs={str(path.relative_to(ROOT)):identity(path) for path in paths},
    limits=dict(address_space_bytes=128*1024*1024,cpu_seconds=20,external_wall_seconds=45),
    interpreter=identity(Path(sys.executable).resolve()))
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status=report['status'],tests=report['tests'],hia_subject_calls=0,
                     report=identity(OUT/'report.json')),sort_keys=True))
