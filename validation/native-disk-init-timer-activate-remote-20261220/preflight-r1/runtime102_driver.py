#!/usr/bin/env python3
"""Fresh exact-source native102, final image, all original gates and independent saved guest replay."""
from pathlib import Path
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import traceback

assert __debug__ and not sys.flags.optimize
MANIFEST = Path(sys.argv[1]).resolve()
MANIFEST_SHA = sys.argv[2]
PLAIN_MANIFEST_SHA = sys.argv[3]
PACKED = MANIFEST.read_bytes()
assert hashlib.sha256(PACKED).hexdigest() == MANIFEST_SHA
PLAIN = gzip.decompress(PACKED)
assert hashlib.sha256(PLAIN).hexdigest() == PLAIN_MANIFEST_SHA
MANIFEST_DATA = json.loads(PLAIN)
SOURCE = MANIFEST_DATA['source_commit']
TREE = MANIFEST_DATA['source_tree']
BASE = MANIFEST.parent
ROOT, RUN, TMP = BASE / 'source', BASE / 'run', BASE / '.tmp'
OUTPUT, IMAGE, GUEST = (BASE / name for name in ('native102', 'image102', 'normal102'))
QEMU = Path('/home/qq/heptakernel-hia-8fc1-20261218/qualified-qemu/runtime/run-qemu')
QEMU_BINARY = Path('/home/qq/heptakernel-hia-8fc1-20261218/qualified-qemu/runtime/usr/bin/qemu-system-x86_64')
TOOLCHAIN = Path('/home/qq/heptakernel-runtime98-951e7f116f9f/.toolchain')
COMPACT = Path('/home/qq/heptakernel-compact58a-951e7f116f9f/build/compact-compiler-r1')
OBJECT_DONOR = Path('/home/qq/heptakernel-runtime98-951e7f116f9f')
TIMERCALL = BASE / 'timercall-restored/release'
BUDGET = 14400
STARTED = time.monotonic()
COMMANDS = []
ARGUMENTS = {
    'core-compiler': TOOLCHAIN/'core-compiler/native-compiler',
    'kernel-compiler-dir': TOOLCHAIN/'kernel-compiler',
    'views-compiler-dir': TOOLCHAIN/'views-compiler',
    'subviews-compiler-dir': TOOLCHAIN/'subviews-compiler',
    'disjoint-compiler-dir': TOOLCHAIN/'disjoint-compiler',
    'capture-compiler-dir': TOOLCHAIN/'capture-compiler',
    'user-frame-compiler-dir': TOOLCHAIN/'frame-compiler',
    'irq-compiler-dir': TOOLCHAIN/'irq-compiler',
    'vm-views-compiler-dir': TOOLCHAIN/'vm-views-compiler',
    'user-views-compiler-dir': TOOLCHAIN/'user-views-compiler',
    'anoncall-compiler-dir': TOOLCHAIN/'anoncall-compiler',
    'bootcall-compiler-dir': TOOLCHAIN/'bootcall-compiler',
    'compact-compiler-dir': COMPACT,
    'timercall-compiler-dir': TIMERCALL,
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path)
    digest, count = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for raw in iter(lambda: stream.read(1048576), b''):
            digest.update(raw)
            count += len(raw)
    return dict(path=str(path), bytes=count, sha256=digest.hexdigest())


def dump(path, value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')


def remaining(limit=None):
    left = BUDGET - (time.monotonic() - STARTED)
    assert left > 0, 'Declared 240-minute complete-pipeline budget exhausted'
    return left if limit is None else min(left, limit)


def command(name, args, *, data=None, limit=None):
    assert '/' not in name and '\\' not in name
    allowed = remaining(limit)
    began = time.monotonic()
    print(json.dumps(dict(stage=name,state='START',elapsed_seconds=began-STARTED)),flush=True)
    dump(RUN/(name+'.command.json'), args)
    dump(RUN/'active-command.json', dict(name=name, args=args, allotted_seconds=allowed,
        declared_total_budget_seconds=BUDGET, started_elapsed_seconds=began-STARTED))
    try:
        result = subprocess.run(args, cwd=ROOT, env=os.environ.copy(), input=data,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=allowed)
    except subprocess.TimeoutExpired as error:
        (RUN/(name+'.stdout')).write_bytes(error.stdout or b'')
        (RUN/(name+'.stderr')).write_bytes(error.stderr or b'')
        row = dict(name=name,args=args,timed_out=True,elapsed_seconds=time.monotonic()-began,
            allotted_seconds=allowed)
        COMMANDS.append(row)
        dump(RUN/(name+'.result.json'),row)
        raise
    (RUN/(name+'.stdout')).write_bytes(result.stdout)
    (RUN/(name+'.stderr')).write_bytes(result.stderr)
    row = dict(name=name,args=args,exit_code=result.returncode,
        elapsed_seconds=time.monotonic()-began,allotted_seconds=allowed,
        stdout=identity(RUN/(name+'.stdout')),stderr=identity(RUN/(name+'.stderr')))
    COMMANDS.append(row)
    dump(RUN/(name+'.result.json'),row)
    print(json.dumps(row,sort_keys=True),flush=True)
    assert result.returncode == 0, row
    return result.stdout


def git(*args):
    return subprocess.check_output(['git',*args],cwd=ROOT,env=os.environ.copy(),timeout=remaining(120)).decode().strip()


def sources(manifest):
    assert git('rev-parse','HEAD') == SOURCE and git('rev-parse','HEAD^{tree}') == TREE
    assert git('status','--porcelain=v1','-uno') == ''
    entries = {}
    raw = subprocess.check_output(['git','ls-tree','-r','-z',SOURCE],cwd=ROOT,timeout=remaining(120))
    for item in raw.split(b'\0'):
        if item:
            meta,name = item.split(b'\t',1)
            entries[name.decode()] = meta.decode().split()
    result = {}
    for name,row in manifest['files'].items():
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        path = ROOT/name
        assert path.is_file() and not path.is_symlink()
        data = path.read_bytes()
        oid = hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        assert (len(data),sha(data),oid) == (row['bytes'],row['sha256'],row['git_blob']), name
        assert entries[name] == [row['git_mode'],'blob',oid]
        result[name] = dict(row)
    assert len(result) == manifest['source_files']
    return result


VALIDATE_PRODUCERS = "\nfrom pathlib import Path\nimport sys, json, hashlib, importlib, gzip\nassert __debug__\nroot=Path(sys.argv[1]); toolchain=Path(sys.argv[2]); compact_dir=Path(sys.argv[3])\nmanifest=json.loads(gzip.decompress(Path(sys.argv[4]).read_bytes()))\nsys.path[:0]=[str(root/'tools'),str(root/'tests')]\npath=Path(manifest['original_twelve_profiles_receipt']); raw=path.read_bytes()\nassert hashlib.sha256(raw).hexdigest()==manifest['original_twelve_profiles_receipt_sha256']\nqualified=json.loads(raw)\nmodules={'kernel':'bootstrap_hia_kernel','capture':'bootstrap_hia_syscall_capture',\n 'frame':'bootstrap_hia_user_frame','irq':'bootstrap_hia_irq_user',\n 'views':'bootstrap_hia_link_views','subviews':'bootstrap_hia_link_subviews',\n 'disjoint':'bootstrap_hia_link_disjoint','vm-views':'bootstrap_hia_vm_views',\n 'user-views':'bootstrap_hia_user_views','anoncall':'bootstrap_hia_anoncall','bootcall':'bootstrap_hia_bootcall'}\nassert qualified['status']=='PASS' and set(qualified['profiles'])==set(modules)|{'core'}\nactual={}\nfor name,module_name in modules.items():\n row=importlib.import_module(module_name).validate_compiler(toolchain/(name+'-compiler'))\n assert row==qualified['profiles'][name],name\n actual[name]=row\ncore=toolchain/'core-compiler/native-compiler'\nassert hashlib.sha256(core.read_bytes()).hexdigest()==qualified['profiles']['core']['sha256']\nactual['core']=qualified['profiles']['core']\ncompact=importlib.import_module('bootstrap_hia_compact')\nrow=compact.validate_compiler(compact_dir)\nassert row['released'] is True and row['compiler_sha256']==manifest['compact_compiler_sha256']\nassert len(compact.identities())==manifest['compact_source_files']==53\nassert compact.identity_digest(compact.identities())==manifest['compact_source_inputs_sha256']\nactual['compact']=row\nrestoration_path=Path(sys.argv[5]); restored=json.loads(restoration_path.read_bytes())\nassert restored['status']=='PASS_RELEASE_RESTORATION'\nassert restored['archive_members']==manifest['timercall_archive_members']==1554\nassert restored['restored_release_files']==manifest['timercall_release_files']==776\nassert restored['compiler_executions']==restored['native_entries']==restored['privileged_terminal_calls']==restored['guest_executions']==0\nassert restored['release_rebuilt'] is restored['runtime_qualified'] is False\nassert restored['source_and_restored_members_reread_unchanged'] is True\ntimer=importlib.import_module('bootstrap_hia_timercall')\nrow=timer.validate_compiler(restoration_path.parent/'release')\nassert row==restored['compiler']\nassert row['compiler_sha256']==manifest['timercall_compiler_sha256']\nassert row['report_sha256']==manifest['timercall_report_sha256']\nassert row['source_inputs_sha256']==manifest['timercall_source_inputs_sha256']\nassert row['metadata_section']=='.hia.tabi' and row['metadata_magic']=='HIATMW01' and row['metadata_contract']==10\nactual['timercall']=row\nprint(json.dumps(dict(status='PASS',profiles=actual,qualified_receipt_sha256=hashlib.sha256(raw).hexdigest()),sort_keys=True))\n"


def producer_snapshot(manifest, validated):
    qualified_path = Path(manifest['original_twelve_profiles_receipt'])
    assert identity(qualified_path)['sha256'] == manifest['original_twelve_profiles_receipt_sha256']
    qualified = json.loads(qualified_path.read_bytes())
    result = {str(qualified_path):identity(qualified_path)}
    profiles = {**qualified['profiles'],'compact':validated['profiles']['compact'],'timercall':validated['profiles']['timercall']}
    for name,receipt in profiles.items():
        directory = TIMERCALL if name=='timercall' else COMPACT if name=='compact' else TOOLCHAIN/(name+'-compiler')
        assert not directory.is_relative_to(ROOT)
        compiler = directory/('native-compiler' if name=='core' else 'compiler')
        expected = receipt.get('sha256',receipt.get('compiler_sha256',receipt.get('artifacts',{}).get('compiler')))
        row = identity(compiler)
        assert row['sha256'] == expected,(name,'compiler',expected)
        result[str(compiler)] = row
        for filename,digest in receipt.get('artifacts',{}).items():
            path = directory/filename
            row = identity(path)
            assert row['sha256'] == digest,(name,filename)
            result[str(path)] = row
        for filename in ('report.json','qualification.json','qualification-report.json','authoring-source.txt',
            'candidate/candidate-seed.hepta','candidate/candidate-self.hepta','candidate-lock.json',
            'bridge/compiler-seed','bridge/compiler-rebuilt',
            'bridge/candidate/candidate-seed.hepta','bridge/candidate/candidate-self.hepta'):
            path = directory/filename
            if path.is_file():
                result[str(path)] = identity(path)
        if name!='core':
            for filename in ('compiler-seed','compiler-rebuilt-1','compiler-rebuilt-2'):
                path = directory/filename
                if path.is_file():
                    row = identity(path)
                    assert row['sha256']==expected,(name,filename)
                    result[str(path)]=row
    restoration = TIMERCALL.parent/'restoration-report.json'
    result[str(restoration)] = identity(restoration)
    member_manifest = ROOT/manifest['timercall_member_manifest']
    expected_members = json.loads(member_manifest.read_bytes())
    assert len(expected_members)==1554
    expected_release = {name:row for name,row in expected_members.items() if name.startswith('release/')}
    assert len(expected_release)==776
    actual_names = set()
    for path in TIMERCALL.rglob('*'):
        assert not path.is_symlink()
        if path.is_file():
            name = str(path.relative_to(TIMERCALL.parent))
            actual_names.add(name)
            row = identity(path)
            assert {key:row[key] for key in ('bytes','sha256')}==expected_release[name]
            result[str(path)] = row
    assert actual_names==set(expected_release)
    return result


PROBE_GROUP = "from pathlib import Path\nimport json\nimport sys\n\nassert __debug__ and not sys.flags.optimize\nroot = Path(sys.argv[1]).resolve()\nkind = sys.argv[2]\nsys.path[:0] = [str(root / 'tools'), str(root / 'tests')]\nif kind == 'native101':\n    import disk_init_import_start_runtime_build_support as owner\n    paths = owner.source_paths()\n    binding = owner.integration_binding()\nelif kind == 'native':\n    import disk_init_timer_activate_runtime_build_support as owner\n    paths = owner.source_paths()\n    binding = owner.integration_binding()\nelif kind == 'image':\n    import build_disk_init_timer_activate_runtime as owner\n    paths = owner.source_paths()\n    binding = owner.source_contract()\nelif kind == 'guest':\n    import test_disk_init_timer_activate_guest as owner\n    paths = set(owner.runtime.source_paths()) | set(owner.normal.source_paths())\n    paths |= owner.runtime.native.base.component.python_closure([Path(owner.__file__).resolve()])\n    paths |= {root / 'tools/disk_init_timer_activate_runtime.mk', owner.timer_component.DOUBLE,\n        root / 'docs/native-disk-init-timer-activate-image.md'}\n    binding = owner.source_contract()\nelse:\n    assert kind == 'producer_restore'\n    import bootstrap_hia_timercall as owner\n    paths = {root / 'tools/restore_hia_timercall_release.py', owner.LOCK, *owner.input_paths()}\n    binding = dict(profile='hepta.hia.program.timercall.v1', compiler_executions=0)\nnames = sorted(str(Path(path).resolve().relative_to(root)) for path in paths)\nassert len(names) == len(set(names)) and all((root / name).is_file() for name in names)\nprint(json.dumps(dict(status='PASS_SOURCE_ONLY', group=kind, source_paths=names, binding=binding), sort_keys=True))\n"

INDEPENDENT_REREAD = '"""Independently reobserve saved runtime102 evidence; never launch a guest."""\nfrom pathlib import Path\nfrom collections import Counter\nimport hashlib\nimport json\nimport re\nimport sys\n\nassert __debug__ and not sys.flags.optimize\nroot, saved, output = (Path(value).resolve() for value in sys.argv[1:4])\nsys.path[:0] = [str(root / \'tools\'), str(root / \'tests\')]\nimport test_disk_init_timer_activate_guest as owner\nimport disk_init_timer_activate_runtime_build_support as native\n\noutput.mkdir(parents=True, exist_ok=False)\nsha = lambda raw: hashlib.sha256(raw).hexdigest()\ncanonical = lambda value: json.loads(json.dumps(value, sort_keys=True))\n\n\ndef identity(path):\n    path = Path(path).resolve()\n    digest, count = hashlib.sha256(), 0\n    with path.open(\'rb\') as stream:\n        for block in iter(lambda: stream.read(1048576), b\'\'):\n            digest.update(block)\n            count += len(block)\n    return dict(path=str(path), bytes=count, sha256=digest.hexdigest())\n\n\ndef original_files():\n    result = {}\n    for path in sorted(saved.parent.rglob(\'*\')):\n        assert not path.is_symlink(), path\n        if path.is_file():\n            result[str(path.relative_to(saved.parent))] = identity(path)\n    return result\n\n\ndef check_machine(machine):\n    for row in machine[\'dumps\'].values():\n        assert identity(row[\'file\'][\'path\']) == row[\'file\']\n        assert row[\'file\'][\'bytes\'] == row[\'bytes\']\n    row = machine[\'cpu_registers_snapshot\']\n    assert identity(row[\'path\']) == row\n    assert canonical(owner.support.cpu_registers(Path(row[\'path\']).read_text())) == machine[\'cpu\']\n\n\nbefore = original_files()\nreport = json.loads(saved.read_bytes())\nassert report[\'schema\'] == owner.SCHEMA and report[\'status\'] == \'PASS\'\nassert report[\'normal_guest_campaign_qualified\'] is True\nassert report[\'runtime_qualified\'] is report[\'full_runtime_matrix_qualified\'] is False\nassert report[\'changed_runtime_image_executions\'] == 0\nbuilt = owner.verify_inputs(report)\nassert report[\'case_plan\'] == owner.cases()\nassert [row[\'case\'] for row in report[\'results\']] == owner.cases()\nmanifest_row = report[\'artifact_manifest\']\nmanifest_path = Path(manifest_row[\'path\'])\nassert identity(manifest_path)[\'sha256\'] == manifest_row[\'sha256\']\nmanifest = json.loads(manifest_path.read_bytes())\nactual = {name: dict(bytes=row[\'bytes\'], sha256=row[\'sha256\']) for name,row in before.items()\n    if Path(name).name not in (\'report.json\', \'artifact-manifest.json\')}\nassert actual == manifest and len(actual) == manifest_row[\'files\']\n\nmetadata_path = Path(report[\'prerequisite_reports\'][\'metadata\'][\'path\'])\nmetadata = json.loads(metadata_path.read_bytes())\nassert metadata[\'schema\'] == owner.metadata.SCHEMA and metadata[\'status\'] == \'PASS\'\nassert (metadata[\'original_rejected_controls\'], metadata[\'added_timer_controls\'],\n        metadata[\'rejected_controls\']) == (56, 48, 104)\nassert len(metadata[\'controls\']) == len({row[\'name\'] for row in metadata[\'controls\']}) == 104\nassert all(row[\'status\'] == \'REJECT\' and row[\'executed\'] is False for row in metadata[\'controls\'])\nassert metadata[\'native_executions\'] == metadata[\'guest_executions\'] == metadata[\'changed_image_executions\'] == 0\nassert metadata[\'original_source_projection\'] == owner.metadata.retained.source_guard.check(root)\nfor name,row in metadata[\'original_artifacts\'].items():\n    assert identity(name) == row\ncurrent = built[\'native\']\nprefix101 = native.read_preserved_runtime(current)\ninputs = native.base.bootcall_inputs(prefix101)\nfor name in (\'linked\', \'image\'):\n    parsed = owner.runtime.elf(Path(built[\'executable\'][name][\'path\']).read_bytes())\n    assert owner.metadata.metadata.bind_image(current[\'object_paths\'], current[\'object_sha256\'],\n        current[\'timer_activate\'][\'caller\'], current[\'timer_activate_selected_provider\'], parsed) == metadata[\'timer_metadata\']\n    assert owner.metadata.retained.owner.bootcall.bind_image(inputs, parsed) == metadata[\'retained_bootcall_metadata\']\n\ntransport = owner.transport.verify_saved(report[\'prerequisite_reports\'][\'transport\'][\'path\'])\nassert transport == report[\'transport_saved_replay\']\nassert transport[\'new_native_entries\'] == transport[\'new_compiled_control_calls\'] == transport[\'guest_executions\'] == 0\ntimer_path = Path(report[\'prerequisite_reports\'][\'timer_component\'][\'path\'])\ntimer = json.loads(timer_path.read_bytes())\nassert timer[\'status\'] == \'PASS\' and timer[\'total_native_coordinator_calls\'] == 882\nassert timer[\'actual_coordinator_calls\'] == 858 and timer[\'compiled_control_calls\'] == 24\nassert timer[\'actual_privileged_terminal_calls\'] == timer[\'guest_executions\'] == 0\ntimer_trace = owner.timer_component.verify_saved(timer_path.parent / \'calls.jsonl.gz\')\nassert timer_trace == timer[\'independent_trace_readback\']\nprotected = json.loads((timer_path.parent / \'protected-shapes.json\').read_bytes())\nassert protected == json.loads((timer_path.parent / \'protected-child.stdout\').read_bytes())\nassert protected[\'status\'] == \'PASS\' and protected[\'native_calls\'] == 12\nassert [(row[\'kind\'],row[\'length\']) for row in protected[\'cases\']] == [\n    (kind,length) for kind in (\'null\',\'protected\') for length in owner.timer_component.BAD_SHAPES]\nassert all(row[\'result\'] == owner.timer_component.MASK - 21 and row[\'observations\'] == [0] * 42\n    for row in protected[\'cases\'])\nattempts = [json.loads(line) for line in (timer_path.parent / \'protected-attempts.jsonl\').read_text().splitlines()]\nassert len(attempts) == 24\nfor index,row in enumerate(protected[\'cases\']):\n    assert attempts[2*index] == dict(kind=row[\'kind\'],length=row[\'length\'],stage=\'before_call\')\n    assert attempts[2*index+1] == dict(row,stage=\'returned\')\n\nresults = []\nfor receipt in report[\'results\']:\n    case = receipt[\'case\']\n    original_path = Path(receipt[\'original_report\'][\'path\'])\n    assert identity(original_path) == receipt[\'original_report\']\n    original = json.loads(original_path.read_bytes())\n    assert original[\'status\'] == \'PASS\' and original[\'runtime_image\'] == built[\'executable\'][\'image\']\n    folder = output / case[\'name\']\n    folder.mkdir()\n    fixture = original[\'fixture\']\n    assert sha(Path(fixture[\'image\']).read_bytes()) == fixture[\'image_sha256\']\n    if case[\'cohort\'] in (\'normal\', \'process\'):\n        (folder / \'debug.log\').write_bytes((original_path.parent / \'debug.log\').read_bytes())\n        machine = original[\'machine\']\n        check_machine(machine)\n        if case[\'cohort\'] == \'normal\':\n            module = original.get(\'module\')\n            if module is not None:\n                assert identity(module[\'path\']) == module\n            observed = owner.support.observe(folder, built, fixture, machine, case[\'kind\'],\n                Path(module[\'path\']) if module is not None else None)\n        else:\n            observed = owner.process.observe(folder, built, fixture, machine)\n        assert canonical(observed) == original[\'observations\']\n        machines = [machine]\n        actual_syscalls, completed_returns = observed[\'actual_syscalls\'], observed[\'completed_returns\']\n    else:\n        assert case[\'cohort\'] == \'timer\'\n        machines = original[\'machine\'][\'snapshots\']\n        assert len(machines) == 2\n        trace_path = original_path.parent / \'hardware.log\'\n        assert identity(trace_path) == original[\'machine\'][\'trace\']\n        trace = trace_path.read_text()\n        all_events = owner.timer.hardware_events(trace)\n        events = [event for event in all_events if event[\'vector\'] == 32]\n        assert len(re.findall(r\'^Servicing hardware INT=0x20$\',trace,re.M)) == len(events)\n        headers = re.findall(r\'^\\s*\\d+: v=20 e=([0-9a-f]+) i=(\\d+) cpl=(\\d+)\',trace,re.M)\n        assert len(headers) == len(events) and all(error == \'0000\' and origin == \'0\' and cpl == \'3\'\n            for error,origin,cpl in headers)\n        assert all(event[\'vector\'] == 32 for event in all_events if event[\'cpl\'] == 3)\n        assert len(events) == machines[-1][\'ticks\'] == original[\'actual_cpl3_irqs\']\n        user = original[\'program\']\n        work = [event for event in events if not(user[\'symbols\'][\'user_pause\'] <= event[\'rip\'] < user[\'symbols\'][\'user_pause_end\'])]\n        assert len(work) >= 2 and len(work) == original[\'workload_irq_events\']\n        wanted = owner.support.expected_calls(fixture)\n        observed = []\n        for index,machine in enumerate(machines):\n            check_machine(machine)\n            snapshot_output = folder / (\'snapshot-\' + str(index))\n            snapshot_output.mkdir()\n            (snapshot_output / \'debug.log\').write_bytes((original_path.parent / (\'snapshot-\'+str(index)) / \'debug.log\').read_bytes())\n            observed.append(dict(runtime=owner.support.observe(snapshot_output,built,fixture,machine,\'positive\'),\n                timer=owner.timer.check_timer(machine,built,fixture,events,wanted)))\n        assert canonical(observed) == original[\'observations\']\n        first,second = machines\n        assert second[\'ticks\'] >= first[\'ticks\'] + 8\n        assert original[\'additional_idle_irqs\'] == second[\'ticks\'] - first[\'ticks\']\n        symbols = built[\'physical_binding\'][\'symbols\']\n        _,at0,get0 = owner.timer.kernel_memory(first,symbols)\n        _,at1,get1 = owner.timer.kernel_memory(second,symbols)\n        for name,size in ((\'runtime_state\',256),(\'frame_bridge_context\',13712),(\'user_first\',8192),\n                (\'pmm_work\',12288),(\'pmm_metadata\',4096),(\'user_memory_work\',12288),(\'user_memory_claim_state\',16),\n                (\'loader_alias_retire_state\',16),(\'loader_alias_retire_receipt\',64),(\'paging_request\',320),(\'paging_receipt\',32),\n                (\'gs_descriptor\',32),(\'process_state\',32)):\n            owner.support.compare(get1(name,size),get0(name,size),\'Saved resumed timer preserves \'+name)\n        for name in owner.support.USER_FRAME_NAMES:\n            label=\'allocated-user-\'+name\n            owner.support.compare(Path(second[\'dumps\'][label][\'file\'][\'path\']).read_bytes(),\n                Path(first[\'dumps\'][label][\'file\'][\'path\']).read_bytes(),\'Saved additional IRQs preserve \'+name)\n        owner.support.compare(at1(symbols[\'syscall_top\']-160,160),at0(symbols[\'syscall_top\']-160,160),\'Saved last syscall frame\')\n        assert owner.timer.corruption_controls(second,built,fixture,events,wanted) == original[\'observer_controls\']\n        assert len(original[\'observer_controls\']) == 8\n        actual_syscalls, completed_returns = user[\'actual_syscall_goal\'], len(wanted)\n        assert (actual_syscalls,completed_returns) == (original[\'actual_syscalls\'],original[\'completed_returns\'])\n    requests = [owner.observe_request(built,machine) for machine in machines]\n    timers = [owner.observe_timer(built,machine) for machine in machines]\n    assert requests == receipt[\'request_observations\'] and timers == receipt[\'timer_observations\']\n    assert (actual_syscalls,completed_returns) == (receipt[\'actual_syscalls\'],receipt[\'completed_returns\'])\n    results.append(dict(name=case[\'name\'],cohort=case[\'cohort\'],status=\'PASS\',snapshots=len(machines),\n        original_report=identity(original_path),actual_syscalls=actual_syscalls,completed_returns=completed_returns,\n        original_observer_reread=True,request_bytes=214*len(machines),timer_bytes=16*len(machines)))\n\nassert len(results) == 14 and Counter(row[\'cohort\'] for row in results) == dict(normal=4,process=6,timer=4)\nassert sum(row[\'snapshots\'] for row in results) == 18\nassert sum(row[\'actual_syscalls\'] for row in results) == report[\'actual_syscalls\']\nassert sum(row[\'completed_returns\'] for row in results) == report[\'completed_returns\']\nassert report[\'actual_syscalls\'] - report[\'completed_returns\'] == 6\nassert original_files() == before\nowner.verify_inputs(report)\nresult = dict(schema=\'heptakernel.runtime102-independent-original-evidence-reread.v1\',status=\'PASS\',\n    original_guest_report=identity(saved),original_files_reread=len(before),original_files_unchanged=True,\n    original_case_reports=14,original_machine_snapshots=18,metadata_controls_retained=104,\n    transport_saved_replay=transport,timer_saved_trace=timer_trace,protected_shape_results_reread=12,\n    complete_request_bytes_compared=3852,complete_timer_observation_bytes_compared=288,\n    cases=results,new_native_entries=0,new_guest_executions=0,new_compilations=0,\n    runtime_qualified=False,full_runtime_matrix_qualified=False,full_linux_acceptance=\'HOLD\')\n(output/\'report.json\').write_text(json.dumps(result,indent=2,sort_keys=True)+\'\\n\')\nprint(json.dumps({key:value for key,value in result.items() if key != \'cases\'},sort_keys=True))\n'

def main():
    packed = MANIFEST.read_bytes()
    assert sha(packed) == MANIFEST_SHA
    raw = gzip.decompress(packed)
    assert sha(raw) == PLAIN_MANIFEST_SHA
    manifest = json.loads(raw)
    assert manifest['source_commit']==SOURCE and manifest['source_tree']==TREE and manifest['source_files']==len(manifest['files'])
    assert manifest['schema']=='heptakernel.runtime102-complete-fixed-source-manifest.v1'
    assert set(manifest['groups'])=={'native101','native','image','guest','producer_restore'}
    assert manifest['original_producer_profiles']==12 and manifest['additional_compact_producer_profiles']==1
    assert manifest['additional_timercall_producer_profiles']==1
    assert len(ARGUMENTS)==14
    ROOT.mkdir(exist_ok=False)
    RUN.mkdir()
    TMP.mkdir(mode=0o700)
    os.environ.update(TMPDIR=str(TMP),PYTHONDONTWRITEBYTECODE='1',GIT_OPTIONAL_LOCKS='0',GIT_TERMINAL_PROMPT='0')
    probe = TMP/'write-fsync-read-probe'
    data = (b'Runtime102 exact source dedicated temporary storage\n'*100)[:4096]
    with probe.open('xb') as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno())
    assert probe.read_bytes()==data
    probe.unlink()
    space = os.statvfs(TMP)
    filesystem = dict(private_tmpdir=str(TMP),mode=oct(TMP.stat().st_mode&0o777),
        capability_probe='PASS',probe_bytes=len(data),available_global_bytes=space.f_bavail*space.f_frsize,
        available_global_inodes=space.f_favail,quota_program=shutil.which('quota'),user_quota='UNKNOWN')
    dump(RUN/'filesystem-preflight.json',filesystem)
    command('filesystem-df',['df','-B1',str(TMP)],limit=60)
    if shutil.which('findmnt'):
        command('filesystem-mount',['findmnt','-T',str(TMP),'-o','TARGET,SOURCE,FSTYPE,OPTIONS'],limit=60)
    command('git-init',['git','init','--quiet','--template=',str(ROOT)],limit=120)
    donor_raw = command('git-object-donor', ['git', '-C', str(OBJECT_DONOR),
        'rev-parse', '--path-format=absolute', '--git-path', 'objects'], limit=120)
    donor_objects = Path(donor_raw.decode().strip()).resolve(strict=True)
    assert donor_objects.is_dir() and donor_objects.name == 'objects'
    assert str(donor_objects).startswith('/home/qq/') and '\n' not in str(donor_objects)
    alternate = ROOT / '.git/objects/info/alternates'
    with alternate.open('x') as stream:
        stream.write(str(donor_objects) + '\n')
    dump(RUN / 'git-object-donor.json', dict(donor_repository=str(OBJECT_DONOR),
        objects=str(donor_objects), purpose='read-only immutable Git object lookup',
        donor_worktree_files_read=False, target_commit=SOURCE, target_tree=TREE,
        every_materialized_source_requires_manifest_git_blob_and_sha256=True))
    command('git-origin',['git','remote','add','origin','https://github.com/TrillionniumFoundation/HeptaKernel.git'],limit=120)
    command('git-promisor',['git','config','remote.origin.promisor','true'],limit=120)
    command('git-filter',['git','config','remote.origin.partialclonefilter','blob:none'],limit=120)
    command('git-sparse-init',['git','sparse-checkout','init','--no-cone'],limit=120)
    command('git-sparse-paths',['git','sparse-checkout','set','--no-cone','--stdin'],
        data=('\n'.join('/'+n for n in sorted(manifest['files']))+'\n').encode(),limit=120)
    command('git-fetch',['git','-c','protocol.version=2','fetch','--no-tags','--depth=1','--filter=blob:none','origin',SOURCE],limit=300)
    command('git-checkout',['git','checkout','--quiet','--detach','FETCH_HEAD'],limit=300)
    before = sources(manifest)
    for name,row in before.items():
        (ROOT/name).chmod(0o555 if row['git_mode']=='100755' else 0o444)
    probes = {}
    for kind in ('native101','native','image','guest','producer_restore'):
        probe=json.loads(command(kind+'-source-preflight',['/usr/bin/python3','-I','-S','-B','-c',PROBE_GROUP,str(ROOT),kind],limit=300))
        assert probe['source_paths']==manifest['groups'][kind]
        assert set(probe['source_paths'])<=set(before)
        probes[kind]=probe
    archive=ROOT/manifest['timercall_archive']
    member_manifest=ROOT/manifest['timercall_member_manifest']
    command('timercall-release-restoration',['/usr/bin/python3','-I','-S','-B',
        str(ROOT/'tools/restore_hia_timercall_release.py'),'--archive',str(archive),
        '--manifest',str(member_manifest),'--output',str(TIMERCALL.parent)],limit=300)
    restoration_path=TIMERCALL.parent/'restoration-report.json'
    restoration_before=identity(restoration_path)
    restoration=json.loads(restoration_path.read_bytes())
    assert restoration['status']=='PASS_RELEASE_RESTORATION'
    assert restoration['archive_members']==1554 and restoration['restored_release_files']==776
    assert restoration['compiler_executions']==restoration['native_entries']==restoration['privileged_terminal_calls']==restoration['guest_executions']==0
    assert restoration['release_rebuilt'] is restoration['runtime_qualified'] is False
    validation_args = ['/usr/bin/python3','-I','-S','-B','-c',VALIDATE_PRODUCERS,str(ROOT),str(TOOLCHAIN),str(COMPACT),str(MANIFEST),str(restoration_path)]
    validated = json.loads(command('producers-before',validation_args,limit=900))
    assert validated['status']=='PASS' and len(validated['profiles'])==14
    producer_before = producer_snapshot(manifest,validated)
    dump(RUN/'source-before.json',before)
    dump(RUN/'producers-custody-before.json',producer_before)
    dump(RUN/'preflight.json',dict(status='PASS_SOURCE_AND_PRODUCERS',source_commit=SOURCE,source_tree=TREE,
        source_files=manifest['source_files'],source_bytes=manifest['source_bytes'],producer_profiles=14,
        producer_artifact_files=len(producer_before),source_probes=probes,filesystem=filesystem,
        timercall_restoration=restoration_before,restored_release_files=776,archive_members=1554,
        declared_total_budget_seconds=BUDGET,elapsed_seconds=time.monotonic()-STARTED,
        native_entries=0,guest_executions=0,producer_bootstraps=0))
    print(json.dumps(dict(stage='fresh-native102-preflight-PASS',source_commit=SOURCE,source_files=manifest['source_files'],
        producer_profiles=14,producer_artifact_files=len(producer_before),total_budget_seconds=BUDGET,
        elapsed_seconds=time.monotonic()-STARTED,native_entries=0,guests=0),sort_keys=True),flush=True)
    for index,test in enumerate(manifest['source_tests']):
        name=test['path']
        assert name in before and name.startswith(('tests/','tools/'))
        test_args = ['/usr/bin/python3','-I','-S','-B',str(ROOT/name)]
        if test['output']:
            test_args.extend(['--output',str(BASE/'source-tests'/str(index))])
        command('source-test-'+str(index),test_args,limit=300)
    cli = ROOT/'tools/build_disk_init_timer_activate_native.py'
    args = ['/usr/bin/python3','-I','-S','-B',str(cli)]
    for flag,path in ARGUMENTS.items():
        args.extend(['--'+flag,str(path)])
    args.extend(['--output',str(OUTPUT)])
    assert not OUTPUT.exists()
    command('native102-build',args,limit=10800)
    path = OUTPUT/'report.json'
    report_before = identity(path)
    report = json.loads(path.read_bytes())
    assert report['schema']=='heptakernel.disk-init-timer-activate-runtime-native-build.v1'
    assert report['status']=='COMPILED' and report['linked_object_count']==102
    assert report['base_native_object_count']==report['timer_activate_existing_objects_unchanged']==101
    assert report['new_native_object_count']==1 and report['timer_activate_original_provider_shared'] is True
    assert len(report['object_paths'])==len(set(report['object_paths']))==102
    assert len(report['source_inputs'])==len(manifest['groups']['native'])
    assert set(report['source_inputs'])=={str(ROOT/name) for name in manifest['groups']['native']}
    assert len(report['compiler_identities'])==13 and {'compact','timercall'}<=set(report['compiler_identities'])
    assert report['timer_activate_runtime_qualified'] is report['timer_activate_full_runtime_stack_proved'] is False
    assert report['timer_activate_mixed_native_prelink_gate_claimed'] is False
    assert report['timer_activate_metadata_bytes']==672 and report['timer_activate_ordinary_graphs_added']==0
    prefix_path=Path(report['preserved_import_start_runtime_report']['path'])
    assert identity(prefix_path)==report['preserved_import_start_runtime_report']
    prefix101=json.loads(prefix_path.read_bytes())
    assert report['object_paths'][:101]==prefix101['object_paths']
    assert report['object_sha256'][:101]==prefix101['object_sha256']
    current102=report
    report=prefix101
    assert report['schema']=='heptakernel.disk-init-import-start-runtime-native-build.v1'
    assert report['status']=='COMPILED' and report['linked_object_count']==101
    assert report['base_native_object_count']==report['import_start_existing_objects_unchanged']==100
    assert report['new_native_object_count']==report['import_start_added_object_count']==1
    assert len(report['object_paths'])==len(set(report['object_paths']))==101
    assert len(report['source_inputs'])==len(manifest['groups']['native101'])
    assert set(report['source_inputs'])=={str(ROOT/name) for name in manifest['groups']['native101']}
    assert len(report['compiler_identities'])==12 and 'compact' in report['compiler_identities']
    assert report['import_start_runtime_qualified'] is False and report['import_start_mixed_native_prelink_gate_claimed'] is False
    component = report['import_start']
    assert component['subject_object_compiles']==10 and component['native_gate_calls_with_subject_objects']==3
    assert component['native_object_count']==component['ordinary_export_count']==3
    assert component['original_provider_objects_byte_identical'] is True
    assert component['stack']['fixed_stack_bytes']==65536 and component['stack']['all_exports_measured'] is True
    assert all(row['required_stack_bytes']<=65536 for row in component['stack']['exports'].values())
    assert component['native_entries']==component['guest_executions']==0
    report=current102
    timer_component=report['timer_activate']
    assert timer_component['status']=='COMPILED' and timer_component['component_native_object_count']==2
    assert timer_component['new_native_object_count']==timer_component['original_terminal_count']==1
    assert timer_component['caller']['empty_PATH_identical_compiles']==2
    provider=timer_component['terminals']['native_disk_init_timer_start']
    assert provider['empty_PATH_identical_compiles']==provider['native']['empty_PATH_identical_compiles']==2
    assert timer_component['compiler_qualification']==validated['profiles']['timercall']
    assert timer_component['actual_privileged_executions']==timer_component['guest_executions']==0
    assert report['timer_activate_component_stack']['fixed_stack_bytes']==65536
    assert report['timer_activate_component_stack']['required_stack_bytes']<=65536
    command('native102-saved-verify',['/usr/bin/python3','-I','-S','-B',str(cli),'--verify-only',str(path)])
    assert identity(path)==report_before
    image_cli=ROOT/'tools/build_disk_init_timer_activate_runtime.py'
    command('image102-build',['/usr/bin/python3','-I','-S','-B',str(image_cli),
        '--native-report',str(path),'--output',str(IMAGE)])
    image_path=IMAGE/'report.json'
    image_before=identity(image_path)
    image=json.loads(image_path.read_bytes())
    assert image['schema']=='heptakernel.disk-init-timer-activate-runtime-build.v1'
    assert image['status']=='BUILT' and image['native_linked_object_count']==102
    assert image['production_assembly_call_sites']==len(image['native_call_binding'])==31
    assert image['native_input_mode']=='verified-preserved-report'
    assert image['native']==report and image['runtime_qualified'] is False
    assert set(image['source_inputs'])==set(manifest['groups']['image'])
    comparison=image['comparison_predecessor']
    assert comparison['native_objects']==101 and comparison['native_report']==report['preserved_import_start_runtime_report']
    assert len(comparison['native_call_binding'])==33 and comparison['runtime_qualification_claimed'] is False
    assert image['native_timer_binding']['native_export']=='native_disk_init_timer_activate'
    assert image['timer_activate_full_runtime_stack_proofs_passed'] is True
    debt=image['timer_activate_boot_call_stack']
    assert debt['status']=='PASS' and debt['actual_complete_runtime_caller_debt_included'] is True
    assert debt['independently_remeasured_from_full_runtime_image'] is True
    assert debt['standalone_numeric_bound_reused'] is debt['full_runtime_stack_proof_substituted'] is False
    assert debt['actual_call_bound_bytes']==debt['caller_debt_bytes']+8+debt['measured_caller_and_provider_function_bytes']
    assert debt['required_for_this_call_bytes']==3*debt['actual_call_bound_bytes']+4096
    assert debt['required_for_this_call_bytes']<=debt['whole_boot_required_bytes']<=65536
    stacks={}
    for name in ('boot_stack_proof','fault_stack_proof','syscall_exit_stack_proof','callback_finish_stack_proof'):
        proof=image[name]
        assert proof['status']=='PASS' and proof['native_regions']==102
        assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
        stacks[name]={key:proof[key] for key in ('status','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes') if key in proof}
        stacks[name]['complete_proof_sha256']=sha(json.dumps(proof,sort_keys=True).encode())
    command('image102-saved-verify',['/usr/bin/python3','-I','-S','-B',str(image_cli),'--verify-only',str(image_path)])
    assert identity(image_path)==image_before and identity(path)==report_before
    command('normal102-guests',['/usr/bin/python3','-I','-S','-B',
        str(ROOT/'tests/test_disk_init_timer_activate_guest.py'),'--runtime-report',str(image_path),
        '--qemu',str(QEMU),'--qemu-binary',str(QEMU_BINARY),'--output',str(GUEST)])
    guest_path=GUEST/'report.json'
    guest_before=identity(guest_path)
    guest=json.loads(guest_path.read_bytes())
    assert guest['schema']=='heptakernel.disk-init-timer-activate-normal-guest-qualification.v1'
    assert guest['status']=='PASS' and guest['normal_guest_campaign_qualified'] is True
    assert guest['boots']==14 and guest['normal_disk_boots']==guest['timer_boots']==4
    assert guest['normal_process_exits']==6
    assert guest['actual_syscalls']-guest['completed_returns']==6
    assert guest['changed_runtime_image_executions']==0
    assert guest['runtime_qualified'] is guest['full_runtime_matrix_qualified'] is False
    assert guest['metadata_rejected_controls']==104 and guest['transport_attempts']==576
    assert guest['transport_native_entries']==128 and guest['transport_control_calls']==9
    assert guest['request_observations']==18 and guest['complete_request_bytes_compared']==3852
    assert guest['timer_observations']==18 and guest['complete_timer_observation_bytes_compared']==288
    assert guest['timer_component_actual_calls']==858 and guest['timer_component_compiled_control_calls']==24
    assert guest['timer_component_qualification']['total_coordinator_calls']==882
    assert set(guest['source_inputs'])==set(manifest['groups']['guest'])
    assert identity(path)==report_before and identity(image_path)==image_before
    command('normal102-independent-reread',['/usr/bin/python3','-I','-S','-B','-c',
        INDEPENDENT_REREAD,str(ROOT),str(guest_path),str(BASE/'reread102')])
    reread_path=BASE/'reread102/report.json'
    replay=json.loads(reread_path.read_bytes())
    assert replay['status']=='PASS' and replay['original_case_reports']==14 and replay['original_machine_snapshots']==18
    assert replay['new_native_entries']==replay['new_guest_executions']==replay['new_compilations']==0
    assert replay['original_files_unchanged'] is True
    assert identity(guest_path)==guest_before and identity(image_path)==image_before and identity(path)==report_before
    assert sources(manifest)==before and MANIFEST.read_bytes()==packed
    after_validated=json.loads(command('producers-after',validation_args,limit=900))
    assert after_validated==validated
    assert producer_snapshot(manifest,after_validated)==producer_before
    assert identity(restoration_path)==restoration_before
    assert sources(manifest)==before
    remaining()
    result=dict(schema='heptakernel.runtime102-complete-remote-run.v1',status='PASS',source_commit=SOURCE,source_tree=TREE,
        source_files=manifest['source_files'],source_bytes=manifest['source_bytes'],source_and_producers_unchanged=True,
        producer_profiles_supplied_and_validated=14,native_compiler_identities_in_report=13,
        native_compiler_identity_names=sorted(report['compiler_identities']),producer_argument_names=sorted(ARGUMENTS),
        producer_bootstraps=0,timercall_restoration=restoration_before,timercall_release_files=776,timercall_archive_members=1554,
        report=report_before,native_objects=102,retained_objects=101,added_objects=1,
        fresh_complete_prefix=True,prior_runtime_reports_reused=False,
        import_component_subject_object_compiles=10,import_component_native_gate_calls=3,
        import_component_ordinary_exports=3,import_component_stack=component['stack'],
        timer_component_subject_object_compiles=4,timer_component_stack=report['timer_activate_component_stack'],
        independent_native_saved_cli='PASS',independent_image_saved_cli='PASS',
        image_report=image_before,guest_report=guest_before,independent_guest_reread=identity(reread_path),
        production_link_and_physical_bindings='PASS',four_original_stack_proofs=stacks,timer_complete_boot_call_stack=debt,
        guest_executions=14,actual_syscalls=guest['actual_syscalls'],completed_returns=guest['completed_returns'],
        native_build_import_component_subject_entries=component['native_entries'],
        native_build_timer_component_privileged_entries=timer_component['actual_privileged_executions'],
        transport_native_entries=128,transport_control_calls=9,metadata_rejected_controls=104,
        timer_functional_original_calls=858,timer_functional_control_calls=24,timer_functional_total_calls=882,
        normal_guest_campaign_qualified=True,full_runtime_matrix_qualified=False,
        all_native_image_and_guest_reports_retained_and_unchanged=True,runtime_qualified=False,full_linux_acceptance='HOLD',
        declared_total_budget_seconds=BUDGET,elapsed_seconds=time.monotonic()-STARTED,
        private_tmpdir=str(TMP),user_quota='UNKNOWN',commands=COMMANDS)
    dump(RUN/'status.json',result)
    print(json.dumps({key:value for key,value in result.items() if key not in ('commands','import_component_stack','timer_component_stack')},sort_keys=True),flush=True)


if __name__=='__main__':
    try:
        main()
    except BaseException as error:
        if RUN.is_dir():
            dump(RUN/'failure.json',dict(status='FAIL',source_commit=SOURCE,source_tree=TREE,error=repr(error),
                traceback=traceback.format_exc(),commands=COMMANDS,elapsed_seconds=time.monotonic()-STARTED,
                declared_total_budget_seconds=BUDGET,completed_execution_counts_require_original_stage_reports=True,
                completed_compiles_and_gates_require_retained_stage_reports=True))
        raise
