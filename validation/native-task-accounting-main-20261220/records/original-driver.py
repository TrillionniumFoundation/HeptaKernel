#!/usr/bin/env python3
"""Fresh exact-source accounting qualification with original validated producers."""
from __future__ import annotations
import argparse, datetime, hashlib, json, os, shutil, signal, socket, subprocess, sys, tarfile, time, traceback
from pathlib import Path

assert __debug__ and not sys.flags.optimize
parser = argparse.ArgumentParser()
parser.add_argument('--commit', required=True)
parser.add_argument('--tree', required=True)
args = parser.parse_args()
assert len(args.commit) == len(args.tree) == 40
assert all(c in '0123456789abcdef' for c in args.commit + args.tree)
root = Path('/home/qq/heptakernel-accounting-main-8a1b-20261220-r2')
profiles = Path('/home/qq/heptakernel-runtime98-951e7f116f9f/.toolchain')
core = profiles / 'core-compiler/native-compiler'
disjoint_directory = profiles / 'disjoint-compiler'
assert not root.exists(), str(root)
root.mkdir(mode=0o700)
output = root / 'build/accounting-main-native-r2'
output.mkdir(parents=True)
private_tmp = output / 'private-tmp'
private_tmp.mkdir(mode=0o700)
commands, completed, frozen, producer_before = [], {}, {}, {}
success, failure = False, None
started = datetime.datetime.now(datetime.timezone.utc).isoformat()
environment = dict(os.environ, GITHUB_SHA=args.commit, GIT_TERMINAL_PROMPT='0',
                   PYTHONDONTWRITEBYTECODE='1', TMPDIR=str(private_tmp))

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    before = path.stat()
    h, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            h.update(block)
            size += len(block)
    after = path.stat()
    assert (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    assert size == before.st_size
    return dict(path=str(path), bytes=size, sha256=h.hexdigest())

def write_json(path, value):
    path = Path(path)
    raw = (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()
    pending = path.with_name(path.name + '.writing')
    with pending.open('wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    pending.replace(path)
    assert path.read_bytes() == raw

def run(label, argv, limit):
    assert label not in {row['label'] for row in commands}
    out, err = output / (label + '.stdout'), output / (label + '.stderr')
    began = time.monotonic()
    row = dict(label=label, args=list(map(str, argv)), source_commit=args.commit,
        started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        timeout_seconds=limit, returncode=None, timed_out=False)
    commands.append(row)
    write_json(output / (label + '-command.json'), row)
    print(json.dumps(dict(stage=label, status='STARTED', source_commit=args.commit)), flush=True)
    with out.open('xb') as stdout, err.open('xb') as stderr:
        process = subprocess.Popen(row['args'], cwd=root, env=environment,
            stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            row['returncode'] = process.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            row['timed_out'] = True
            os.killpg(process.pid, signal.SIGTERM)
            try:
                row['returncode'] = process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                row['returncode'] = process.wait(timeout=30)
    row.update(elapsed_seconds=time.monotonic()-began, stdout=identity(out), stderr=identity(err))
    write_json(output / (label + '-command.json'), row)
    print(json.dumps(dict(stage=label, returncode=row['returncode'], timed_out=row['timed_out'],
        elapsed_seconds=row['elapsed_seconds'])), flush=True)
    assert row['returncode'] == 0 and not row['timed_out'], row

def check_sources():
    for name, expected in frozen.items():
        raw = (root / name).read_bytes()
        assert dict(bytes=len(raw), sha256=sha(raw)) == expected['identity'], name
        assert (output / 'source-inputs' / name).read_bytes() == raw, name
    assert subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=root) == b''

def prefixes():
    rows = {}
    for component, expected in (('cputime-values',323),('rusage-adjusted-snapshot',209),('rusage-values',142)):
        directory = output / (component + '-host')
        row = dict(expected_entries=expected, state='NOT_OBSERVED')
        for name in ('report', 'counters'):
            path = directory / (name + '.json')
            row[name + '_present'] = path.exists()
            if path.exists():
                try:
                    value = json.loads(path.read_bytes())
                    row[name + '_identity'] = identity(path)
                    if name == 'report':
                        row.update(report_status=value.get('status'), reported_subject_entries=value.get('subject_entry_calls'))
                    else:
                        row.update(state='LAST_PERSISTED_PREFIX_ONLY', last_persisted_counters=value)
                except Exception as error:
                    row[name + '_read_error'] = repr(error)
        if component in completed:
            row.update(state='COMPLETE_HOST_AND_SAVED_VERIFICATION', **completed[component])
        rows[component] = row
    return rows

try:
    shutil.copyfile(Path(__file__), output / 'original-driver.py')
    write_json(output / 'environment.json', dict(hostname=socket.gethostname(), python=sys.version,
        python_executable=identity(sys.executable), source_commit=args.commit, expected_tree=args.tree,
        root=str(root), profiles=str(profiles), free_bytes_at_start=shutil.disk_usage(root).free,
        explicit_environment={n:environment[n] for n in ('GITHUB_SHA','GIT_TERMINAL_PROMPT',
            'PYTHONDONTWRITEBYTECODE','TMPDIR','PATH','LD_LIBRARY_PATH')}, started_utc=started))
    run('git-init', ['git','init',str(root)], 60)
    # Read the original local Git object store as an immutable cache. No source
    # file is copied from its working tree and the donor is never modified.
    donor = Path('/home/qq/heptakernel-runtime98-951e7f116f9f')
    donor_objects = Path(subprocess.check_output(
        ['git','-C',str(donor),'rev-parse','--git-path','objects'],text=True).strip())
    if not donor_objects.is_absolute():
        donor_objects = donor / donor_objects
    donor_objects = donor_objects.resolve()
    assert donor_objects.is_dir()
    alternates = root/'.git/objects/info/alternates'
    with alternates.open('x') as stream:
        stream.write(str(donor_objects)+'\n')
    write_json(output/'read-only-git-object-cache.json',dict(donor=str(donor),
        objects=str(donor_objects),working_tree_source_bytes_used=False,
        donor_mutated=False,all_candidate_files_require_exact_commit_binding=True))
    prior = Path('/home/qq/heptakernel-accounting-main-8a1b-20261220-r1/build/accounting-main-native-r1-complete.tar.gz')
    assert identity(prior)['sha256'] == '47bf19f7bf5b062e6528227d0bd287fa62a2dcd8cd6a0dfa29e0b91985aeb3fd'
    shutil.copyfile(prior,output/'original-checkout-failure-r1.tar.gz')
    run('git-origin', ['git','remote','add','origin','https://github.com/TrillionniumFoundation/HeptaKernel.git'], 30)
    run('sparse-init', ['git','sparse-checkout','init','--cone'], 60)
    run('sparse-set', ['git','sparse-checkout','set','.github','arch','compatibility','docs','src','tests',
        'third_party','tools','validation/native-task-accounting-values-20261219'], 60)
    run('fetch', ['git','fetch','--depth=1','--filter=blob:none','--no-tags','origin',args.commit], 600)
    run('checkout', ['git','checkout','--detach',args.commit], 300)
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip() == args.commit
    assert subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=root,text=True).strip() == args.tree
    assert subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=root) == b''
    sys.path[:0] = [str(root/'tests'), str(root/'tools')]
    import bootstrap_hia_link_disjoint as disjoint
    import task_cputime_values_build_support as cpu
    import task_rusage_adjusted_snapshot_build_support as snapshot
    import task_rusage_values_build_support as usage
    paths = set()
    for module in (cpu, snapshot, usage):
        module.source_binding()
        paths.update(module.source_paths())
    paths.update((root/'tools/check_task_accounting_main_integration.py',
                  root/'compatibility/task-accounting-main-integration.json'))
    names = sorted(str(path.relative_to(root)) for path in paths)
    records = subprocess.check_output(['git','ls-tree','-rz',args.commit,'--',*names],cwd=root)
    blobs = {}
    for row in records.split(b'\0'):
        if row:
            header,name = row.split(b'\t',1)
            mode,kind,digest = header.decode().split()
            assert mode in ('100644','100755') and kind == 'blob'
            blobs[name.decode()] = digest
    assert set(blobs) == set(names)
    for name in names:
        path = root/name
        assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest() == blobs[name]
        frozen[name] = dict(identity=dict(bytes=len(raw),sha256=sha(raw)),git_blob=blobs[name])
        saved = output/'source-inputs'/name
        saved.parent.mkdir(parents=True,exist_ok=True)
        saved.write_bytes(raw)
    write_json(output/'source-closure.json',dict(source_commit=args.commit,tree=args.tree,
        source_count=len(frozen),files=frozen))
    core_lock = json.loads((root/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert identity(core)['sha256'] == core_lock['compiler_sha256']
    qualification = disjoint.validate_compiler(disjoint_directory)
    producer_paths = [core, disjoint_directory/'report.json']
    producer_paths += [disjoint_directory/name for name in ('compiler-seed','compiler','compiler-rebuilt-1',
        'compiler-rebuilt-2','candidate/candidate-seed.hepta','candidate/candidate-self.hepta')]
    for path in producer_paths:
        before = identity(path)
        producer_before[str(path)] = before
        saved = output/'producer-copies'/path.relative_to(profiles)
        saved.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(path,saved)
        assert identity(saved)['sha256'] == before['sha256']
    write_json(output/'producer-validation-before.json',dict(core=identity(core),
        qualification=qualification,files=producer_before,new_producer_bootstraps=0))
    run('integration-source-check-before',[sys.executable,'-I','-S','-B',
        'tools/check_task_accounting_main_integration.py','--report',str(output/'integration-source-before.json')],120)
    run('historical-archive-check',[sys.executable,'-I','-S','-B',
        'validation/native-task-accounting-values-20261219/verify_archive.py'],120)
    for component,prefix,expected,graph in (
        ('cputime-values','TASK_CPUTIME_VALUES',323,(1,1,1,0)),
        ('rusage-adjusted-snapshot','TASK_RUSAGE_ADJUSTED_SNAPSHOT',209,(3,8,5,3)),
        ('rusage-values','TASK_RUSAGE_VALUES',142,(1,3,3,0))):
        prepared,native,host = [output/(component+'-'+suffix) for suffix in ('prepared','native','host')]
        settings = [prefix+'_PYTHON='+sys.executable,prefix+'_CORE_COMPILER='+str(core),
            prefix+'_DISJOINT_COMPILER_DIR='+str(disjoint_directory),prefix+'_PREPARED_OUTPUT='+str(prepared),
            prefix+'_NATIVE_OUTPUT='+str(native),prefix+'_NATIVE_REPORT='+str(native/'report.json'),
            prefix+'_HOST_OUTPUT='+str(host),prefix+'_HOST_REPORT='+str(host/'report.json'),
            prefix+'_STACK_CONTROLS_OUTPUT='+str(output/(component+'-stack-controls'))]
        run(component+'-source-prepare',['make','-j1','check-task-'+component+'-source',
            'prepare-task-'+component,*settings],600)
        run(component+'-native-verify',['make','-j1','build-task-'+component+'-native',
            'verify-task-'+component+'-native',*settings],2400)
        run(component+'-host',['make','-j1','test-task-'+component,*settings],3900)
        run(component+'-saved',['make','-j1','verify-task-'+component+'-saved',*settings],1800)
        nr = json.loads((native/'report.json').read_bytes())
        hr = json.loads((host/'report.json').read_bytes())
        counters = json.loads((host/'counters.json').read_bytes())
        assert nr['status'] == 'COMPILED'
        assert tuple(nr[k] for k in ('object_count','record_count','export_count','external_relocations')) == graph
        assert nr['stack']['fixed_stack_bytes'] == 65536 and nr['stack']['required_stack_bytes'] <= 65536
        assert hr['status'] == 'PASS' and hr['subject_entry_calls'] == expected
        assert hr['host_runtime_qualified'] is True and hr['verification']['entries'] == expected
        assert counters['phase'] == 'DONE'
        assert all(counters[k] == expected for k in ('attempts','returns','raw_records','verified'))
        assert hr['actual_getrusage_calls'] == hr['actual_wait4_calls'] == 0
        assert hr['full_linux_acceptance'] == 'HOLD'
        completed[component] = dict(subject_entries=expected,native_report=identity(native/'report.json'),
            host_report=identity(host/'report.json'),counters=identity(host/'counters.json'),
            required_stack_bytes=nr['stack']['required_stack_bytes'],complete_original_saved_verification=True)
        check_sources()
        write_json(output/'completed-components.json',completed)
        print(json.dumps(dict(component=component,status='PASS',actual_subject_entries=expected,
            saved_verification_added_subject_calls=0)),flush=True)
    run('integration-source-check-after',[sys.executable,'-I','-S','-B',
        'tools/check_task_accounting_main_integration.py','--report',str(output/'integration-source-after.json')],120)
    check_sources()
    assert disjoint.validate_compiler(disjoint_directory) == qualification
    for path,before in producer_before.items():
        assert identity(path) == before
    write_json(output/'producer-validation-after.json',dict(qualification=qualification,
        files=producer_before,unchanged=True))
    assert sum(row['subject_entries'] for row in completed.values()) == 674
    success = True
except BaseException as error:
    failure = dict(error=repr(error),traceback=traceback.format_exc())
    raise
finally:
    terminal = dict(schema='heptakernel.accounting-main-native-terminal.v1',
        status='PASS' if success else 'FAIL',source_commit=args.commit,expected_tree=args.tree,
        source_count=len(frozen),root=str(root),output=str(output),started_utc=started,
        finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),new_producer_bootstraps=0,
        components=prefixes(),failure=failure,commands=commands,
        successful_complete_subject_entries=sum(row['subject_entries'] for row in completed.values()),
        failed_or_partial_entries_not_in_success_total=True,guest_executions=0,real_scheduler_samples=0,
        default_syscalls_qualified=False,full_linux_acceptance='HOLD')
    write_json(output/'terminal-report.json',terminal)
    try:
        members = {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file()}
        write_json(output/'archive-manifest.json',dict(source_commit=args.commit,source_tree=args.tree,
            members=members,complete_output_file_inventory=True))
        archive = output.parent/'accounting-main-native-r2-complete.tar.gz'
        assert not archive.exists()
        with tarfile.open(archive,'w:gz') as bundle:
            bundle.add(output,arcname='accounting-main-native-r2',recursive=True)
        verified = 0
        with tarfile.open(archive,'r:gz') as bundle:
            for item in bundle:
                if not item.isfile():
                    continue
                name = str(Path(item.name).relative_to('accounting-main-native-r2'))
                raw = bundle.extractfile(item).read()
                if name == 'archive-manifest.json':
                    assert raw == (output/name).read_bytes()
                else:
                    expected = members[name]
                    assert len(raw) == expected['bytes'] and sha(raw) == expected['sha256']
                verified += 1
        assert verified == len(members)+1
        receipt = dict(status='PRESERVED',archive=identity(archive),source_commit=args.commit,
            source_tree=args.tree,verified_members=verified,terminal_report=identity(output/'terminal-report.json'),
            actual_successful_subject_entries=terminal['successful_complete_subject_entries'],
            additional_archive_verification_subject_entries=0)
        write_json(output.parent/'accounting-main-native-r2-archive-receipt.json',receipt)
        print(json.dumps(dict(terminal_status=terminal['status'],successful_complete_subject_entries=
            terminal['successful_complete_subject_entries'],archive=receipt['archive'],verified_members=verified)),flush=True)
    except BaseException as archive_error:
        write_json(output.parent/'accounting-main-native-r2-archive-failure.json',
            dict(error=repr(archive_error),traceback=traceback.format_exc()))
        if success:
            raise
