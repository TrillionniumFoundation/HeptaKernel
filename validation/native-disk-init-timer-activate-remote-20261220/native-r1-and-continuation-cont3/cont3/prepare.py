"""Prepare a same-run continuation without editing or replacing any original evidence."""
from pathlib import Path
import ast
import base64
import gzip
import hashlib
import json
import time

assert __debug__ and not __import__('sys').flags.optimize
base = Path(__file__).resolve().parent
prior = Path('/workspace/scratch/8a1b0a69d7ca/runtime102-runner-r1')
remote_prior = '/home/qq/heptakernel-runtime102-70ae388d-8a1b-r1'
remote_base = '/home/qq/heptakernel-runtime102-70ae388d-8a1b-cont3'
sha = lambda data: hashlib.sha256(data).hexdigest()
read = lambda name: json.loads((prior / name).read_bytes())
dump = lambda name, data: (base / name).write_text(json.dumps(data, sort_keys=True, indent=2) + '\n')
manifest = read('source-manifest.json')
original_manifest = json.loads(json.dumps(manifest))
context = json.loads((base / 'prefix-context-source-derived.json').read_bytes())
actual = read('prefix-source-custody-observation.json')
assert context['source_paths'] == actual['actual_source_paths']
assert context['report_inputs_used_to_derive_expectation'] is False
assert len(manifest['groups']['native101']) == 483
assert context['base_source_files'] == 492 and context['source_files'] == 496
assert len(manifest['groups']['native']) == actual['current_source_count'] == 504
assert set(context['source_paths']) <= set(manifest['groups']['native'])
extra = set(context['source_paths']) - set(manifest['groups']['native101'])
non_python = set(context['declared_non_python_additions'])
python = extra - non_python
assert len(extra) == 13 and len(non_python) == 4 and len(python) == 9
assert all(name.endswith('.py') for name in python)
assert context['retained_freeze_source']['sha256'] == manifest['files']['tools/build_hia_vfs_read_stage.py']['sha256']
manifest['groups']['native101_context'] = context['source_paths']
proof = dict(status='PASS_SOURCE_DERIVED_CONTEXT_MATCHES_ORIGINAL_ACTUAL_REPORT',
    source_commit=manifest['source_commit'], source_tree=manifest['source_tree'],
    isolated_native101_sources=483, imported_native101_sources=492,
    original_freeze_loop_native101_sources=496, complete_native102_sources=504,
    inherited_python_additions=sorted(python), declared_non_python_additions=sorted(non_python),
    retained_freeze_loop_AST_sha256=context['retained_freeze_loop_AST_sha256'],
    retained_freeze_source_sha256=context['retained_freeze_source']['sha256'],
    retained_freeze_loop_AST_serialization=context['retained_freeze_loop_AST_serialization'],
    retained_freeze_loop_AST_structure=context['retained_freeze_loop_AST_structure'],
    retained_freeze_loop_display_AST_sha256=context['retained_freeze_loop_display_AST_sha256'],
    local_python_version=context['python_version'],
    source_based_expectation_used_report_inputs=False, expectation_equals_actual=True,
    original_source_names_removed=[], original_gates_removed=[], new_native_builds=0,
    new_native_entries=0, new_guest_executions=0)
dump('source-context-proof.json', proof)
preserved = read('r1-preservation-identities.json')
assert preserved['terminal']['state'] == 'failed' and preserved['terminal']['terminal_publication_confirmed'] is True
original_files = {row['path']: row for row in preserved['failure_file_identities']}
for remote in original_files:
    row = original_files[remote]
    data = (prior / Path(remote).name).read_bytes()
    assert (len(data), sha(data)) == (row['bytes'], row['sha256'])
for filename, remote in [('runtime102_driver.py', remote_prior + '/driver.py'),
                         ('source-manifest.json.gz', remote_prior + '/source-manifest.json.gz')]:
    data = (prior / filename).read_bytes()
    original_files[remote] = dict(path=remote, bytes=len(data), sha256=sha(data))
for label in ('producer', 'native'):
    row = preserved[label]
    original_files[row['path']] = dict(path=row['path'], bytes=row['size'], sha256=row['sha256'])
producer_stdout = read('producers-before.result.json')['stdout']
assert sha((prior / 'producers-before.stdout').read_bytes()) == producer_stdout['sha256']
original_files[producer_stdout['path']] = producer_stdout
assert original_files[remote_prior + '/driver.py']['sha256'] == 'f895765d0b55befec968ad7cb13840dd91e834577516c44c70772aae846b2d71'
assert original_files[remote_prior + '/source-manifest.json.gz']['sha256'] == '6365a73131bb777e86331a04413606af1cb9326686122b3f17f1c9acde687ac2'
assert original_files[remote_prior + '/native102/report.json']['sha256'] == '0930488e8e5e74627e4347914118832a794900ca980ded2d4e9692216744e57d'
fixture = read('fixture-tool-observation.json')
configuration = read('mke2fs-configuration-observation.json')
assert configuration['MKE2FS_CONFIG_environment'] is None
assert len(configuration['text'].encode()) == configuration['bytes'] == 775
assert sha(configuration['text'].encode()) == configuration['sha256']
assert set(fixture['tools']) == {'MKE2FS', 'DEBUGFS', 'E2FSCK'}
assert all(row['original_PATH_lookup'] is None for row in fixture['tools'].values())
manifest.update(schema='heptakernel.runtime102-same-run-continuation-manifest.v1',
    source_context='Same published source; original isolated groups retained, inherited101 source closure independently derived from exact original freeze-loop AST under native102 entry imports.',
    original_job_id='1a292828acb-774e-bcd0', original_terminal_status=preserved['terminal'],
    original_launch_unix_ms=1797754358475, original_total_budget_seconds=14400,
    original_run_files=original_files,
    original_plain_manifest_sha256=sha((prior / 'source-manifest.json').read_bytes()),
    inherited_context=proof, fixture_tools=fixture['tools'], fixture_configuration=configuration,
    continuation_new_complete_native_builds=0, same_run_fresh_native_report_reused=True)
fence = json.loads(Path('/tmp/heptakernel-8a1b-runtime102-cont1-observations/cont1_retirement.json').read_bytes())
observed = json.loads(Path('/tmp/heptakernel-8a1b-runtime102-cont1-observations/cont1_root_observation.json').read_bytes())
assert fence['future_original_launch_fenced'] is fence['retirement_publication_confirmed'] is True
assert fence['job_id'] == '1a292970a8b-774e-bde9'
assert fence['historical_execution_outcome'] == observed['historical_execution_outcome'] == 'unknown'
assert observed['base_exists'] is observed['base_is_symlink'] is observed['historical_zero_execution_claimed'] is False
assert observed['current_bound_processes'] == []
manifest['fenced_previous_continuation'] = fence
manifest['fenced_previous_root_observation'] = observed
typed = json.loads((base / 'typed-context-preflight.json').read_bytes())
assert typed['status'] == 'PASS_LOCAL_REMOTE_ALL_TYPED_AST_FIELDS_AND_INHERITED_SOURCE_NAMES_IDENTICAL'
assert typed['complete_source_names_equal_expected'] is True
assert typed['retained_freeze_loop_AST_sha256'] == context['retained_freeze_loop_AST_sha256']
assert typed['retained_freeze_loop_AST_structure'] == context['retained_freeze_loop_AST_structure']
assert typed['retained_freeze_loop_AST_serialization'] == context['retained_freeze_loop_AST_serialization'] == 'explicit-node-fields-and-scalar-types.v1'
cont2 = Path('/tmp/heptakernel-8a1b-runtime102-runner-cont2')
failed_terminal = json.loads((cont2 / 'observed/terminal-status.json').read_bytes())
assert failed_terminal['job_id'] == '1a2929ae56e-774e-be1b'
assert failed_terminal['state'] == 'failed' and failed_terminal['exit_code'] == 1
assert failed_terminal['terminal_publication_confirmed'] is failed_terminal['output_complete'] is True
assert failed_terminal['automatic_retry'] is False
failed_identity = json.loads((cont2 / 'observed/failure-identity.json').read_bytes())
assert sha((cont2 / 'observed/failure.json').read_bytes()) == failed_identity['sha256']
manifest['original_run_files'][failed_identity['path']] = dict(path=failed_identity['path'], bytes=failed_identity['size'], sha256=failed_identity['sha256'])
failed_driver = (cont2 / 'runtime102_continue.py').read_bytes()
assert sha(failed_driver) == 'a2ba0abcd8f20d2973815cab34f7494421345c3dc8ea8dc3109b4dd112f50a63'
failed_driver_path = '/home/qq/heptakernel-runtime102-70ae388d-8a1b-cont2/driver.py'
manifest['original_run_files'][failed_driver_path] = dict(path=failed_driver_path, bytes=len(failed_driver), sha256=sha(failed_driver))
manifest['typed_AST_context_cross_interpreter_preflight'] = typed
manifest['previous_failed_continuation_terminal_status'] = failed_terminal
assert manifest['files'] == original_manifest['files']
plain = (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode()
packed = gzip.compress(plain, mtime=0)
(base / 'source-manifest.json').write_bytes(plain)
(base / 'source-manifest.json.gz').write_bytes(packed)


def change(text, old, new, count=1):
    assert text.count(old) == count, (old, text.count(old), count)
    return text.replace(old, new)


old = (prior / 'runtime102_driver.py').read_text()
header = old[:old.index('def main():')]
header = change(header, 'Fresh exact-source native102, final image, all original gates and independent saved guest replay.',
    'Same-run native102 continuation: retain failed runner, independently verify native custody, complete original image and guest gates.')
header = change(header, "ROOT, RUN, TMP = BASE / 'source', BASE / 'run', BASE / '.tmp'",
    "PRIOR_BASE = Path('/home/qq/heptakernel-runtime102-70ae388d-8a1b-r1')\nROOT, RUN, TMP = PRIOR_BASE / 'source', BASE / 'run', BASE / '.tmp'")
header = change(header, "OUTPUT, IMAGE, GUEST = (BASE / name for name in ('native102', 'image102', 'normal102'))",
    "OUTPUT, IMAGE, GUEST = PRIOR_BASE / 'native102', BASE / 'image102', BASE / 'normal102'")
header = change(header, "TIMERCALL = BASE / 'timercall-restored/release'", "TIMERCALL = PRIOR_BASE / 'timercall-restored/release'")
header = change(header, 'STARTED = time.monotonic()',
    'ORIGINAL_LAUNCH_UNIX_MS = 1797754358475\nINHERITED_WALL_SECONDS = time.time() - ORIGINAL_LAUNCH_UNIX_MS / 1000\nassert 0 <= INHERITED_WALL_SECONDS < BUDGET\nSTARTED = time.monotonic() - INHERITED_WALL_SECONDS')
context_probe = (base / 'probe_prefix_context.py').read_text()
header += 'PROBE_PREFIX_CONTEXT = ' + repr(context_probe) + '\n\n\n'
tail = old[old.index("    path = OUTPUT/'report.json'"):]
tail = change(tail, "manifest['groups']['native101']", "manifest['groups']['native101_context']", 2)
tail = change(tail, "    report_before = identity(path)\n", "    report_before = identity(path)\n    assert report_before == manifest['original_run_files'][str(path)]\n")
tail = change(tail, "    remaining()\n    result=dict(",
    "    assert fixture_snapshot(manifest, 'after') == fixture_before\n    for name, expected in original_files.items():\n        assert identity(name) == expected, ('original run evidence changed', name)\n    remaining()\n    result=dict(")
tail = change(tail, "schema='heptakernel.runtime102-complete-remote-run.v1'", "schema='heptakernel.runtime102-complete-same-run-continuation.v1'")
tail = change(tail, 'fresh_complete_prefix=True,prior_runtime_reports_reused=False,',
    "fresh_complete_prefix=False,prior_runtime_reports_reused=True,\n        reused_native_is_original_same_fixed_source_fresh_run=True,\n        original_failed_job_id=manifest['original_job_id'],original_failure_retained=True,\n        original_fresh_native_build=completed[0],continuation_new_complete_native_builds=0,\n        inherited_source_context=manifest['inherited_context'],fixture_custody=fixture_before,\n        previous_continuation_fence=manifest['fenced_previous_continuation'],\n        historical_total_guest_executions_not_inferred=True,\n        previous_failed_continuation_terminal_status=manifest['previous_failed_continuation_terminal_status'],")
tail = change(tail, 'declared_total_budget_seconds=BUDGET,elapsed_seconds=time.monotonic()-STARTED,',
    'declared_total_budget_seconds=BUDGET,original_launch_unix_ms=ORIGINAL_LAUNCH_UNIX_MS,\n        remaining_original_budget_seconds=remaining(),elapsed_seconds=time.monotonic()-STARTED,')
driver = header + (base / 'preflight.txt').read_text() + tail
ast.parse(driver)
(base / 'runtime102_continue.py').write_text(driver)
old_ast, new_ast = ast.parse(old), ast.parse(driver)
helpers = {}
for name in ('sha', 'identity', 'dump', 'remaining', 'command', 'git', 'sources', 'producer_snapshot'):
    one = next(node for node in old_ast.body if isinstance(node, ast.FunctionDef) and node.name == name)
    two = next(node for node in new_ast.body if isinstance(node, ast.FunctionDef) and node.name == name)
    assert ast.dump(one, include_attributes=False) == ast.dump(two, include_attributes=False)
    helpers[name] = True
for name in ('VALIDATE_PRODUCERS', 'PROBE_GROUP', 'INDEPENDENT_REREAD'):
    get = lambda tree: next(node for node in tree.body if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == name for target in node.targets))
    assert ast.dump(get(old_ast), include_attributes=False) == ast.dump(get(new_ast), include_attributes=False)
    helpers[name] = True
original_tail = old[old.index("    path = OUTPUT/'report.json'"):old.index("    remaining()\n    result=dict(")]
candidate_tail = driver[driver.index("    path = OUTPUT/'report.json'"):driver.index("    assert fixture_snapshot(manifest, 'after')")]
reversed_tail = candidate_tail.replace("    assert report_before == manifest['original_run_files'][str(path)]\n", '')
reversed_tail = reversed_tail.replace("manifest['groups']['native101_context']", "manifest['groups']['native101']")
assert reversed_tail == original_tail
assert "command('native102-build'" not in driver
preservation = dict(status='PASS_CONTINUATION_GENERATOR_PRESERVATION_ONLY',
    original_driver_sha256=sha(old.encode()), candidate_driver_sha256=sha(driver.encode()),
    original_helpers_and_embedded_program_ASTs_unchanged=helpers,
    original_native_image_guest_gate_body_reversibly_preserved=True,
    original_gate_body_only_changes=['Independently derived inherited source expectation replaces isolated101 group.', 'Original native report identity additionally pinned.'],
    original_total_budget_seconds=14400, original_launch_unix_ms=1797754358475,
    elapsed_original_budget_includes_interruption_and_preparation=True,
    producer_profiles_retained=14, no_new_complete_native_build=True,
    complete_source_files_unchanged=762, original_current102_source_group_unchanged=504,
    image_group_unchanged=582, guest_group_unchanged=617, same_run_fresh_native_reuse_explicit=True)
dump('driver-preservation.json', preservation)
bootstrap = '''from pathlib import Path
import base64,gzip,hashlib,json,os,sys,time
assert __debug__ and not sys.flags.optimize
payload=json.load(sys.stdin)
base=Path('/home/qq/heptakernel-runtime102-70ae388d-8a1b-cont3')
assert payload['base']==str(base)
raw=payload['driver'].encode('utf-8')
packed=base64.b64decode(payload['packed_manifest_base64'],validate=True)
assert hashlib.sha256(raw).hexdigest()==payload['driver_sha256']
assert hashlib.sha256(packed).hexdigest()==payload['manifest_sha256']
manifest=json.loads(gzip.decompress(packed))
assert hashlib.sha256(gzip.decompress(packed)).hexdigest()==payload['plain_manifest_sha256']
assert time.time()<manifest['original_launch_unix_ms']/1000+manifest['original_total_budget_seconds']
config=manifest['fixture_configuration']['text'].encode()
assert hashlib.sha256(config).hexdigest()==manifest['fixture_configuration']['sha256']
base.mkdir(mode=0o700,exist_ok=False)
for name,data in [('driver.py',raw),('source-manifest.json.gz',packed),('mke2fs.conf',config)]:
 path=base/name
 with path.open('xb') as stream:
  stream.write(data);stream.flush();os.fsync(stream.fileno())
 path.chmod(0o444)
 assert path.read_bytes()==data
receipt={k:v for k,v in payload.items() if k not in ('driver','packed_manifest_base64')}
with (base/'bootstrap-receipt.json').open('x') as stream:
 json.dump(receipt,stream,sort_keys=True,indent=2);stream.write('\\n');stream.flush();os.fsync(stream.fileno())
print(json.dumps(dict(stage='bootstrap',status='PASS',**receipt),sort_keys=True),flush=True)
argv=['/usr/bin/python3','-I','-S','-B','-u',str(base/'driver.py'),str(base/'source-manifest.json.gz'),payload['manifest_sha256'],payload['plain_manifest_sha256']]
os.execve(argv[0],argv,os.environ.copy())
'''
env = dict(read('launch-payload.json')['env'])
env['PATH'] += ':/usr/sbin:/sbin'
env.update({key: row['path'] for key, row in fixture['tools'].items()})
env['MKE2FS_CONFIG'] = remote_base + '/mke2fs.conf'
payload = dict(base=remote_base, source_commit=manifest['source_commit'], source_tree=manifest['source_tree'],
    original_failed_job_id=manifest['original_job_id'], original_launch_unix_ms=1797754358475,
    original_total_pipeline_budget_seconds=14400, new_complete_native_builds=0,
    native_report_reuse='verified same-run fixed-source fresh102 output; original failure retained',
    source_files=762, source_bytes=manifest['source_bytes'], producer_profiles=14,
    group_counts={key:len(value) for key,value in manifest['groups'].items()},
    idempotency_key='heptakernel-runtime102-70ae388d-8a1b-cont3',
    driver_sha256=sha(driver.encode()), manifest_sha256=sha(packed), plain_manifest_sha256=sha(plain),
    driver=driver, packed_manifest_base64=base64.b64encode(packed).decode())
request = dict(host='ai395', executable='/usr/bin/python3', args=['-I','-S','-B','-u','-c',bootstrap],
    cwd='/home/qq', env=env, stdin=json.dumps(payload,sort_keys=True), idempotency_key=payload['idempotency_key'],
    cpu_quota_percent=200, memory_max_bytes=8589934592, nice=5,
    timeout_seconds=int(1797754358.475+14400-time.time()))
assert 0 < request['timeout_seconds'] < 14400 and len(request['stdin'].encode()) < 1048576
dump('launch-payload.json', request)
dump('launch-receipt.json', {key:value for key,value in payload.items() if key not in ('driver','packed_manifest_base64')})
dump('manifest-summary.json', dict(status='PASS_CONTINUATION_PREPARED_NOT_EXECUTED',
    source_commit=manifest['source_commit'], source_tree=manifest['source_tree'],
    source_files=762, source_bytes=manifest['source_bytes'], groups=payload['group_counts'],
    original_failed_job_id=manifest['original_job_id'], original_total_budget_seconds=14400,
    timeout_seconds=request['timeout_seconds'], native_report_sha256=preserved['native']['sha256'],
    original_fresh_native_build_seconds=205.86081168893725, new_complete_native_builds=0,
    driver_sha256=payload['driver_sha256'], manifest_sha256=payload['manifest_sha256'],
    plain_manifest_sha256=payload['plain_manifest_sha256'], stdin_bytes=len(request['stdin'].encode())))
print(json.dumps(read('terminal-status.json'),sort_keys=True))
print(json.dumps(preservation,sort_keys=True))
print((base/'manifest-summary.json').read_text())
