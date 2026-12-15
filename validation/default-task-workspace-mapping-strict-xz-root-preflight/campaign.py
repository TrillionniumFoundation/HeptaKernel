"""Complete ordinary allocated-buffer campaign and immediate full preservation."""
import datetime, hashlib, json, subprocess, sys, time, traceback
from pathlib import Path

BASE = Path('/tmp')
ROOT = BASE / 'heptakernel-mapping-source'
PREPARED = BASE / 'heptakernel-mapping-prepared-xz-r3'
HOST = BASE / 'heptakernel-mapping-host-xz-r3'
OUT = BASE / 'heptakernel-mapping-xz-r3-pipeline'
OUT.mkdir(exist_ok=False)
NATIVE = BASE / 'heptakernel-mapping-native-json-stable'
record = dict(schema='heptakernel.mapping-complete-xz-campaign.v1', status='RUNNING',
    source_candidate='a6fb6989aa25642308804f32f65bb5c62a1c9ab3',
    source_author='ef726a46387611039fb1e5e01e142d920d7d1eee',
    source_peer='e3b9db35c8838b0259195e55e2dcfec8acdf6bc5',
    actual_static_evidence='9acbe28508c5b63f6834b2d8f222a329f5ca4d5d',
    subject_scope='Complete ordinary allocated-buffer mapping campaign; no protected or inaccessible pointers, deliberate faults, privileged operations, modified machine code or guest.',
    started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), phases=[])

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def identity(path):
    path = Path(path)
    size = path.stat().st_size
    h = hashlib.sha256()
    g = hashlib.sha1(b'blob ' + str(size).encode() + b'\0')
    with path.open('rb') as stream:
        while data := stream.read(65536):
            h.update(data)
            g.update(data)
    return dict(path=str(path), bytes=size, sha256=h.hexdigest(), git_blob=g.hexdigest())

def save():
    (OUT / 'pipeline.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')

def phase(label, command, timeout):
    folder = OUT / label
    folder.mkdir(exist_ok=False)
    item = dict(phase=label, command=command, cwd=str(ROOT), status='RUNNING', started_utc=now())
    record['phases'].append(item)
    save()
    start = time.monotonic()
    try:
        with (folder / 'stdout.txt').open('wb') as out, (folder / 'stderr.txt').open('wb') as err:
            result = subprocess.run(command, cwd=ROOT, stdout=out, stderr=err, check=False, timeout=timeout)
        item.update(returncode=result.returncode, status='PASS' if result.returncode == 0 else 'FAIL')
    except BaseException as error:
        item.update(status='ERROR', error=repr(error))
        (folder / 'exception.txt').write_text(traceback.format_exc())
        raise
    finally:
        item.update(finished_utc=now(), elapsed_seconds=time.monotonic() - start)
        for name in ('stdout.txt', 'stderr.txt', 'exception.txt'):
            if (folder / name).exists():
                item[name] = identity(folder / name)
        (folder / 'command.json').write_text(json.dumps(item, indent=2, sort_keys=True) + '\n')
        save()
        print(json.dumps(dict(phase=label, status=item['status'], elapsed_seconds=item['elapsed_seconds'], returncode=item.get('returncode')), sort_keys=True), flush=True)
    if result.returncode:
        print((folder / 'stderr.txt').read_text(), flush=True)
        raise RuntimeError('Complete phase failed: ' + label)
    return item

save()
try:
    preflight = json.loads((BASE / 'heptakernel-mapping-host-preflight-xz/report.json').read_bytes())
    assert preflight['status'] == 'SOURCE_PREFLIGHT_PASS'
    assert len(preflight['unchanged_helpers']) == 20 and len(preflight['static_steps']) == 6
    assert identity(ROOT / 'tests/test_default_task_workspace_mapping.py')['git_blob'] == '7aadd3fccf573a74e3009a611f040de610f7446a'
    args = [sys.executable, '-I', '-S', '-B', str(ROOT / 'tests/test_default_task_workspace_mapping.py')]
    phase('prepare', args + ['--prepare-only', '--output', str(PREPARED)], 2700)
    prepared = json.loads((PREPARED / 'report.json').read_bytes())
    assert prepared['status'] == 'PREPARED' and prepared['actual_subject_calls'] == 0
    assert prepared['actual_completed_model_inventory_rows'] == 7940
    phase('host', args + ['--native-report', str(NATIVE / 'report.json'), '--prepared', str(PREPARED), '--output', str(HOST)], 5400)
    host = json.loads((HOST / 'report.json').read_bytes())
    assert host['status'] == 'PASS' and host['host_qualified'] is True
    assert host['actual_subject_calls'] == host['attempted_subject_calls'] == 7940
    assert host['complete_readback']['status'] == 'PASS'
    assert host['complete_readback']['additional_subject_calls'] == 0
    assert host['complete_readback']['complete_payload_bytes'] == 8216693324
    assert host['complete_readback']['complete_guard_bytes'] == 6097920
    qualification = dict(status='PASS', actual_subject_calls=host['actual_subject_calls'],
        attempted_subject_calls=host['attempted_subject_calls'], source_candidate=record['source_candidate'],
        source_author=record['source_author'], source_peer=record['source_peer'],
        actual_static_evidence=record['actual_static_evidence'], prepare=record['phases'][0], host=record['phases'][1],
        complete_readback=host['complete_readback'], model_inventory=prepared['model_only_inventory'],
        original_object_pins=host['original_object_pins'], original_reports=dict(
            prepared=identity(PREPARED / 'report.json'), host=identity(HOST / 'report.json'),
            native=identity(NATIVE / 'report.json')),
        extra_subject_calls_for_replay=0, new_compiler_calls=0, guest_calls=0, physical_qualification=False,
        full_linux_acceptance='HOLD')
    record.update(qualification=qualification, before_preservation_utc=now())
    save()
    (OUT / 'before-preservation.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
    archive = Path('/dev/shm/heptakernel-mapping-xz-r3-complete.tar.xz')
    assert not archive.exists()
    groups = dict(host=str(HOST), prepared=str(PREPARED), native=str(NATIVE), source=str(ROOT),
        prepare_command=str(OUT / 'prepare'), host_command=str(OUT / 'host'),
        preflight=str(BASE / 'heptakernel-mapping-host-preflight-xz'))
    producer_root = Path('/workspace/scratch/f5e805a347a4/vm-workspace/source/build')
    for name in ('core-compiler', 'kernel-compiler', 'link-views-compiler', 'link-subviews-compiler', 'link-disjoint-compiler'):
        groups['original-producers/' + name] = str(producer_root / name)
    spec = dict(archive=str(archive), delivery='/dev/shm/heptakernel-mapping-xz-r3-delivery',
        groups=groups, qualification=qualification,
        files=[dict(path='execution/' + p.name, local_path=str(p)) for p in (
            Path(__file__), BASE / 'heptakernel-preflight-mapping-host-xz.py',
            BASE / 'heptakernel-mapping-host-inputs-xz.json', BASE / 'heptakernel-mapping-host-author-report.json',
            BASE / 'heptakernel-mapping-xz-root-transform.json', BASE / 'heptakernel-mapping-xz-preflight-tool-receipt.json',
            OUT / 'before-preservation.json')],
        expose=[dict(path=name, local_path=str(p)) for name, p in (
            ('host-report.json', HOST / 'report.json'), ('prepared-report.json', PREPARED / 'report.json'),
            ('native-report.json', NATIVE / 'report.json'), ('preflight-report.json', BASE / 'heptakernel-mapping-host-preflight-xz/report.json'),
            ('host-command.json', OUT / 'host/command.json'), ('prepare-command.json', OUT / 'prepare/command.json'),
            ('before-preservation.json', OUT / 'before-preservation.json'))])
    spec_path = OUT / 'preservation-spec.json'
    spec_path.write_text(json.dumps(spec, indent=2, sort_keys=True) + '\n')
    phase('preserve', [sys.executable, '-I', '-S', '-B', str(BASE / 'heptakernel-preserve-streaming-v2.py'), str(spec_path)], 2700)
    delivery = json.loads(Path('/dev/shm/heptakernel-mapping-xz-r3-delivery/delivery.json').read_bytes())
    record.update(status='PASS', completed_delivery_files=len(delivery), finished_utc=now())
    save()
    print(json.dumps(dict(status='PASS', actual_subject_calls=7940, complete_delivery_files=len(delivery)), sort_keys=True), flush=True)
except BaseException as error:
    record.update(status='FAIL', error=repr(error), finished_utc=now())
    (OUT / 'exception.txt').write_text(traceback.format_exc())
    save()
    raise
