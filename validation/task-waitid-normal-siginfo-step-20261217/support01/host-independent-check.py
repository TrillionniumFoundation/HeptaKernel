#!/usr/bin/env python3
"""Independent source-only peer. Never import project modules or invoke native code."""
import ast
from collections import Counter
import copy
import difflib
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from types import SimpleNamespace

BASE = Path('/workspace/scratch/284970d60e09')
OUT = BASE / 'composition-host-peer112'
HOST = BASE / 'composition-support111/source/tests/test_task_waitid_normal_siginfo_step.py'
OLD = BASE / 'composition-support111/revisions/revision1/tests/test_task_waitid_normal_siginfo_step.py'
BUILDER = BASE / 'composition-support111/source/tests/task_waitid_normal_siginfo_step_build_support.py'
NORMAL = BASE / 'composition-support111/original-inputs/tests/test_task_waitid_normal_step.py'
OWNER = BASE / 'composition-support111/original-inputs/tests/test_task_terminal_wait.py'
FORMATTER = BASE / 'wait-family-100/publication105/files/tests/test_task_waitid_siginfo_normal.py'
PINS = {
    HOST: 'b1c8267d609013045e7d24de9f0d540c288aa5e4872daee5e83285bf611530e9',
    OLD: 'd7b74c50fd680a22d6aa5033615ab1ad8d8457b58d5ac91db1b0951600721cd2',
    BUILDER: '122f982e4f74c85578b8e482ff3dfcc535c5567d69d636c9d415a7344ee34547',
    NORMAL: 'c96d3a67e677e1f468c7ed8c372ff097886b9d589aa0482caf20cf79db17f6a3',
    OWNER: 'e68219ddca795427b065dc0f9276415689c2f51f36fbb32f38332805701938ce',
    FORMATTER: '469d32110fc2a58c42d04a9884c825910cf6cb5e28e95485a5b19539c82af912',
}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def identity(path):
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=digest(data),
                git_blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest())

source_ids = {str(p): identity(p) for p in PINS}
texts = {}
trees = {}
for path, wanted in PINS.items():
    raw = path.read_bytes()
    assert digest(raw) == wanted, path
    texts[path] = raw.decode('utf-8')
    trees[path] = ast.parse(raw, filename=str(path))
    compile(trees[path], str(path), 'exec')  # Python syntax only, never execute module.

def functions(path):
    return {node.name: node for node in trees[path].body if isinstance(node, ast.FunctionDef)}

old_functions, new_functions = functions(OLD), functions(HOST)
assert set(old_functions) == set(new_functions)
changed_functions = [name for name in new_functions
                     if ast.dump(new_functions[name], include_attributes=False) !=
                     ast.dump(old_functions[name], include_attributes=False)]
assert changed_functions == ['run']
assert Counter(texts[HOST].splitlines()) == Counter(texts[OLD].splitlines())

extract_records = []
def extract(path, names, namespace):
    found = functions(path)
    assert set(names).issubset(found)
    body = [copy.deepcopy(found[name]) for name in names]
    for function in body:
        for node in ast.walk(function):
            assert not isinstance(node, (ast.Import, ast.ImportFrom)), function.name
            if isinstance(node, ast.Name):
                assert node.id not in {'native', 'C', 'os', 'Path', 'subprocess', '__import__',
                                       'eval', 'exec', 'compile', 'open', 'input'}, function.name
    module = ast.fix_missing_locations(ast.Module(body=body, type_ignores=[]))
    exec(compile(module, str(path)+'::<EXTRACTED_PURE_FUNCTIONS>', 'exec'), namespace)
    extract_records.append(dict(path=str(path), definitions=names,
                                module_sha256=digest(ast.dump(module, include_attributes=False).encode())))
    return namespace

MASK = (1 << 64) - 1
MAGIC = 0x3130304c54414948
READY = int.from_bytes(b'HIAWID01', 'little')
WNOWAIT = 0x01000000
SIZES = (96, 128, 1088)
GUARD, TAIL = 64, 32
FIELDS = (0, 4, 8, 16, 20, 24)
common = dict(struct=struct, hashlib=hashlib, Counter=Counter, sha=digest, MASK=MASK,
              MAGIC=MAGIC, READY=READY, WNOWAIT=WNOWAIT)
owner = extract(OWNER, ['word', 'words', 'canonical'], dict(common))
normal = extract(NORMAL, ['normalize_scalar', 'prediction'],
                 dict(common, SIZES=(64, 128, 544), original=SimpleNamespace(canonical=owner['canonical']),
                      word=owner['word'], words=owner['words']))
preserved = tuple(at for at in range(128) if all(not offset <= at < offset+4 for offset in FIELDS))
formatter = extract(FORMATTER, ['prediction'],
                    dict(common, SIZES=(32, 128, 128), OFFSETS=FIELDS, PRESERVED=preserved))
assert len(preserved) == 104
constants = {}
for node in trees[HOST].body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        if node.targets[0].id in ('CONTROL_ROWS', 'PROVIDER_VARIANTS'):
            constants[node.targets[0].id] = ast.literal_eval(node.value)
pure_names = ['word', 'words', 'changed', 'pattern', 'canonical', 'ledger', 'request',
              'normal_prediction', 'format_prediction', 'prediction', 'protected_payloads',
              'protocol_payloads', 'rejection_reasons', 'assert_before', 'campaign', 'inventory',
              'planned_metrics', 'guarded', 'verify_guarded', 'oracle_controls', 'provider_witness',
              'validate_observation', 'verify_plan', 'new_history', 'verify_continuity',
              'collect_observation_summary', 'new_counts']
host = extract(HOST, pure_names, dict(common, SIZES=SIZES, GUARD=GUARD, TAIL=TAIL,
                                     FIELDS=FIELDS, **constants))
seed = hashlib.sha256(b'HeptaKernel normal waitid staged ledger and siginfo histories v1').digest()
rows = host['campaign'](seed)
wanted = host['inventory'](rows)
metrics = host['verify_plan'](rows)
controls = host['oracle_controls'](rows)
assert len(rows) == 1826 and controls['rejection_count'] == 994
assert metrics['planned_payload_bytes'] == 2571062
assert metrics['planned_guard_bytes'] == 701184

cross_normal = cross_formatter = preservation_checks = 0
for row in rows:
    before = row['before']
    raw, live, work = (value[:size] for value, size in zip(before, SIZES, strict=True))
    normal_inputs = (raw[:64], live, work[384:928])
    expected, after, info = normal['prediction'](normal_inputs, (64, 128, 544))
    actual, next_live, result, reason = host['normal_prediction'](raw[:64], live)
    assert actual == expected and next_live == after[1], row['name']
    assert (result is None) == (expected != 0), row['name']
    if result is not None:
        assert result == after[2][:128]
    cross_normal += 1
    uid = host['word'](raw, 72)
    if result is not None and uid <= 0xffffffff:
        ctx = host['words'](1, 0, uid, 0)
        expected_status, expected_after, _ = formatter['prediction']((ctx, result, work[128:256]), (32, 128, 128))
        status, data = host['format_prediction'](result, uid, work[128:256])
        assert (status, data) == (expected_status, expected_after[2])
        cross_formatter += 1
    provider = row['variant'] if row['variant'] in constants['PROVIDER_VARIANTS'] else None
    status, after, info = host['prediction'](before, row['lengths'], provider)
    assert (status, after, info) == (row['expected_result'], row['expected_after'], row['model'])
    if not info['staged']:
        assert after == before
    if status:
        assert after[1] == before[1] and after[2][:256] == before[2][:256]
        preservation_checks += 1
    else:
        assert all(after[2][128+at] == before[2][128+at] for at in preserved)

hia_paths = {
    'caller': BASE/'waitid-composition107/source/src/task_waitid_normal_siginfo_step.hepta',
    'normal': BASE/'wait-family-100/caller-sources/src/task_waitid_normal_step.hepta',
    'formatter': BASE/'wait-family-100/publication105/files/src/task_waitid_siginfo_normal.hepta',
}
hia_pins = {
    'caller': '7f1871c0871e00458e8bcf3cd2356d0d4531864a008b039c4348cb940abf0809',
    'normal': 'ed8241250a392f968d0b5d9b6123ff629d21d800a9e0ab569d84655d367e8a1a',
    'formatter': 'b2c0ec6a185455f2064b613a41a2b2327118806e227282edc78656ca361bc58d',
}
hia_identities = {role: identity(path) for role, path in hia_paths.items()}
mutation_checks = []
for name, role, old, new, witness in constants['CONTROL_ROWS']:
    raw = hia_paths[role].read_bytes()
    assert digest(raw) == hia_pins[role]
    assert raw.count(old.encode()) == 1
    mutated = raw.replace(old.encode(), new.encode(), 1)
    assert mutated != raw and mutated.endswith(b'end\n') and b'\n\n' not in mutated
    for regex in (rb'^fn ([A-Za-z_0-9]+)\(', rb'^import ([A-Za-z_0-9]+)\(', rb'^export (.+)$'):
        assert re.findall(regex, raw, re.M) == re.findall(regex, mutated, re.M)
    mutation_checks.append(dict(name=name, role=role, original_sha256=digest(raw),
                                controlled_source_sha256=digest(mutated), exact_replacement_count=1,
                                compiler_invocations=0))

# The remaining checks use model-produced bytes and invented address integers.
# They are not native observations and must never be saved as host qualification.
libraries = {variant: dict(path='SYNTHETIC_MODEL_NOT_LOADED/'+str(variant), bytes=0,
                           sha256=digest(('synthetic-library-'+str(variant)).encode()))
             for variant in (None,) + tuple(row[0] for row in constants['CONTROL_ROWS'])}
source_check = dict(synthetic_placeholder=True, actual_current_source_checks=0)
history = host['new_history']()
roots_by_case = {}
next_pointer = 0x100000
trace_lines, journal_lines, proofs = [], [], []
continuity_controls = []
for index, (case, planned) in enumerate(zip(rows, wanted, strict=True), 1):
    roots, refresh = [], {}
    for slot, payload in enumerate(case['before']):
        if slot in case['reuse']:
            previous, previous_slot = case['reuse'][slot]
            root = roots_by_case[previous][previous_slot]
            if slot in case['refresh']:
                refresh[str(slot)] = root['bytes'].hex()
                root['bytes'] = root['bytes'][:GUARD] + payload[:96] + root['bytes'][GUARD+96:]
        else:
            root = dict(identifier=case['name']+'/'+str(slot), pointer=next_pointer,
                        bytes=b'\x69'*GUARD+payload+b'\xb7'*GUARD)
            next_pointer += 0x10000
        roots.append(root)
    roots_by_case[case['name']] = roots
    before = tuple(root['bytes'] for root in roots)
    payloads = tuple(raw[GUARD:-GUARD] for raw in before)
    variant = case['variant'] if case['variant'] in constants['PROVIDER_VARIANTS'] else None
    actual, model_after, model_info = host['prediction'](payloads, case['lengths'], variant)
    if case['negative_control']:
        actual ^= 1 << 32  # Synthetic comparator rejection; no compiled mutant executed.
    model_after = list(model_after)
    if model_info['staged']:
        work = bytearray(model_after[2])
        work[512:928] = hashlib.shake_256(('synthetic-private-scratch-'+str(index)).encode()).digest(416)
        model_after[2] = bytes(work)
    after = host['guarded'](model_after)
    record = dict(index=index, case=planned, normal_return=True, actual_u64=str(actual),
                  shared_library=libraries[case['variant']],
                  before_guarded_hex=[raw.hex() for raw in before],
                  after_guarded_hex=[raw.hex() for raw in after],
                  before_request_refresh_guarded_hex=refresh,
                  allocation_ids=[root['identifier'] for root in roots],
                  addresses=[str(root['pointer']) for root in roots],
                  allocation_ranges=[[root['pointer']-GUARD, root['pointer']+len(raw)-GUARD]
                                     for root, raw in zip(roots, before, strict=True)])
    if case['name'].endswith('-original-retry') and len(continuity_controls) < 3:
        broken = list(before)
        altered = bytearray(broken[2]); altered[GUARD+512] ^= 1; broken[2] = bytes(altered)
        try:
            host['verify_continuity'](case, record, copy.deepcopy(history), tuple(broken), after)
        except AssertionError:
            continuity_controls.append(dict(case=case['name'], changed_private_before_byte=512,
                                            silently_reset_scratch_rejected=True))
        else:
            raise AssertionError('Synthetic private continuity tampering was accepted')
    host['verify_continuity'](case, record, history, before, after)
    _, proof = host['validate_observation'](case, actual, before, after)
    proofs.append(proof)
    for root, raw in zip(roots, after, strict=True):
        root['bytes'] = raw
    line = json.dumps(record, sort_keys=True, separators=(',', ':'))+'\n'
    trace_lines.append(line)
    events = [dict(stage='ATTEMPT', index=index, case=planned, shared_library=libraries[case['variant']],
                   source_check=source_check),
              dict(stage='RETURN', index=index, name=case['name'], actual_u64=str(actual)),
              dict(stage='RAW', index=index, name=case['name'], record_sha256=digest(line.encode())),
              dict(stage='VERIFIED', index=index, name=case['name'], proof=proof, source_check=source_check)]
    journal_lines.extend(json.dumps(event, sort_keys=True, separators=(',', ':'))+'\n' for event in events)
synthetic_summary = host['collect_observation_summary'](rows, proofs, history)
assert len(continuity_controls) == 3

# Exercise only the actual saved parser loop, with all artifact/native preambles omitted.
saved_with = [node for node in new_functions['verify_saved'].body if isinstance(node, ast.With)]
assert len(saved_with) == 1
parser_module = ast.fix_missing_locations(ast.Module(body=copy.deepcopy(saved_with[0].body), type_ignores=[]))
for node in ast.walk(parser_module):
    assert not isinstance(node, (ast.Import, ast.ImportFrom, ast.With))
    if isinstance(node, ast.Name):
        assert node.id not in {'native', 'C', 'os', 'Path', 'open', 'eval', '__import__'}
replay = dict(host, json=json, rows=rows, wanted=wanted, libraries=libraries,
              source_check=source_check, history=host['new_history'](), proofs=[], actual_counts=Counter(),
              trace=iter(trace_lines), journal=iter(journal_lines))
exec(compile(parser_module, str(HOST)+'::<SAVED_IN_MEMORY_PARSER_ONLY>', 'exec'), replay)
expected_counts = dict(attempts=1826, returns=1826, raw_records=1826, verified=1826,
                       baseline=1803, provider_witnesses=12, caller_controls=11, source_checks=3652)
assert dict(replay['actual_counts']) == expected_counts
assert replay['history'] == history and replay['proofs'] == proofs
assert host['collect_observation_summary'](rows, replay['proofs'], replay['history']) == synthetic_summary

early_commit_controls = []
for variant in constants['PROVIDER_VARIANTS']:
    case = next(row for row in rows if row['variant'] == variant)
    before = case['before']; actual = case['expected_result']
    for where in ('live-ledger', 'public-normal'):
        after = list(case['expected_after'])
        if where == 'live-ledger':
            after[1] = after[2][256:384]+after[1][128:]
        else:
            after[2] = after[2][384:512]+after[2][128:]
        try:
            host['validate_observation'](case, actual, host['guarded'](before), host['guarded'](after))
        except AssertionError:
            early_commit_controls.append(dict(variant=variant, early_commit=where, rejected=True))
        else:
            raise AssertionError((variant, where, 'premature public commit accepted'))
assert len(early_commit_controls) == 6

def call_name(node):
    return ast.unparse(node.func) if isinstance(node, ast.Call) else None

def is_emit(statement, stage):
    return (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
            and call_name(statement.value) == 'emit_journal'
            and any(isinstance(node, ast.keyword) and node.arg == 'stage'
                    and isinstance(node.value, ast.Constant) and node.value.value == stage
                    for node in ast.walk(statement.value)))

def entry_body(tree):
    runs = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'run']
    matches = [node.body for node in ast.walk(runs[0]) if isinstance(node, ast.For)
               and any(isinstance(statement, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == 'actual'
                               for target in statement.targets) for statement in node.body)]
    assert len(matches) == 1
    return matches[0]

fault_results = []
for path, revision in ((OLD, 1), (HOST, 2)):
    body = entry_body(trees[path])
    indices = {stage: next(i for i, node in enumerate(body) if is_emit(node, stage))
               for stage in ('ATTEMPT', 'RETURN', 'RAW', 'VERIFIED')}
    actual_index = next(i for i, node in enumerate(body) if isinstance(node, ast.Assign)
                        and any(isinstance(target, ast.Name) and target.id == 'actual' for target in node.targets))
    trace_index = next(i for i, node in enumerate(body) if isinstance(node, ast.Expr)
                       and isinstance(node.value, ast.Call) and call_name(node.value) == 'trace.write')
    source_index = max(i for i, node in enumerate(body[:indices['VERIFIED']])
                       if isinstance(node, ast.AugAssign) and ast.unparse(node.target) == "counts['source_checks']")
    assert indices['ATTEMPT'] < actual_index < indices['RETURN'] < trace_index < indices['RAW']
    for stage, category in (('RETURN', None), ('RAW', None), ('VERIFIED', 'baseline'),
                            ('VERIFIED', 'provider_witnesses'), ('VERIFIED', 'caller_controls')):
        start = dict(RETURN=actual_index, RAW=trace_index, VERIFIED=source_index)[stage]
        segment = ast.fix_missing_locations(ast.Module(body=copy.deepcopy(body[start:indices[stage]+1]), type_ignores=[]))
        events = []
        class FakeTrace:
            def write(self, value): events.append('TRACE_WRITE')
            def flush(self): events.append('TRACE_FLUSH')
            def fileno(self): return 73
        def marker_function(*args):
            events.append('PYTHON_MARKER_RETURN')
            return 0
        def fail_journal(stream, value):
            events.append('JOURNAL_'+value['stage']+'_OSERROR')
            raise OSError('independent source-only injected journal failure')
        counts = host['new_counts']()
        namespace = dict(counts=counts, function=marker_function, args=[],
                         emit_journal=fail_journal, journal=object(), index=1,
                         case=dict(name='SYNTHETIC_PHASE_COUNTER_ONLY', negative_control=category == 'caller_controls'),
                         trace=FakeTrace(), raw_line='SYNTHETIC_NO_NATIVE\n', sha=digest,
                         os=SimpleNamespace(fsync=lambda fd: events.append('TRACE_FSYNC')),
                         proofs=[], proof=dict(synthetic=True), current_sources=dict(synthetic=True),
                         variant=constants['PROVIDER_VARIANTS'][0] if category == 'provider_witnesses' else None,
                         PROVIDER_VARIANTS=constants['PROVIDER_VARIANTS'])
        try:
            exec(compile(segment, str(path)+'::<PHASE_COUNTER_PYTHON_STUB>', 'exec'), namespace)
        except OSError as error:
            assert str(error) == 'independent source-only injected journal failure'
        else:
            raise AssertionError('Expected injected journal failure')
        field = dict(RETURN='returns', RAW='raw_records', VERIFIED='verified')[stage]
        assert counts[field] == int(revision == 2), (revision, stage, category, counts)
        if category is not None:
            assert counts[category] == int(revision == 2)
            assert counts['source_checks'] == 1
        if stage == 'RAW':
            assert events[:3] == ['TRACE_WRITE', 'TRACE_FLUSH', 'TRACE_FSYNC']
        if stage == 'RETURN':
            assert events[0] == 'PYTHON_MARKER_RETURN'
        fault_results.append(dict(revision=revision, stage=stage, category=category,
                                  counter_after_journal_failure=counts[field],
                                  category_after_journal_failure=counts.get(category) if category else None,
                                  events=events, native_entries=0,
                                  extracted_ast_sha256=digest(ast.dump(segment, include_attributes=False).encode())))

body = entry_body(trees[HOST])
raw_index = next(i for i, node in enumerate(body) if is_emit(node, 'RAW'))
continuity_index = next(i for i, node in enumerate(body) if isinstance(node, ast.Expr)
                        and isinstance(node.value, ast.Call) and call_name(node.value) == 'verify_continuity')
validate_index = next(i for i, node in enumerate(body) if isinstance(node, ast.Assign)
                     and isinstance(node.value, ast.Call) and call_name(node.value) == 'validate_observation')
assert raw_index < continuity_index < validate_index
for path, before in source_ids.items():
    assert identity(Path(path)) == before
for role, before in hia_identities.items():
    assert identity(hia_paths[role]) == before

report = dict(
    schema='heptakernel.task-waitid-normal-siginfo-step-host-source-peer.v1',
    status='SOURCE_REVIEW_PASS', reviewer='/root/waitid_composition107', reviewed_revision=2,
    candidate=identity(HOST), builder=identity(BUILDER), source_identities=source_ids,
    hia_source_identities=hia_identities,
    checks=dict(python_files_AST_parsed=6, python_files_syntax_compiled_not_executed=6,
                project_module_imports=0, extracted_pure_definition_modules=extract_records,
                original_host_top_level_functions=len(new_functions), changed_functions=changed_functions,
                unchanged_functions=len(new_functions)-1, source_lines_unchanged_multiset=True,
                campaign_plan=metrics, original_normal_model_cross_comparisons=cross_normal,
                original_formatter_model_cross_comparisons=cross_formatter,
                model_nonzero_preservation_cases=preservation_checks,
                comparator_rejections=controls['rejection_count'], mutation_token_checks=mutation_checks,
                synthetic_private_continuity_tampering_rejections=continuity_controls,
                synthetic_premature_commit_rejections=early_commit_controls,
                full_current_source_and_hia_hashes_unchanged_after_checks=True),
    synthetic_replay=dict(label='SYNTHETIC_NO_NATIVE', records=len(rows), journal_records=len(journal_lines),
                          trace_bytes=sum(len(line.encode()) for line in trace_lines),
                          trace_sha256=digest(''.join(trace_lines).encode()),
                          journal_bytes=sum(len(line.encode()) for line in journal_lines),
                          journal_sha256=digest(''.join(journal_lines).encode()),
                          reconstructed_parser_counts=dict(replay['actual_counts']),
                          actual_source_checks_during_parser_loop=0,
                          saved_parser_AST_sha256=digest(ast.dump(parser_module, include_attributes=False).encode()),
                          full_verify_saved_executed=False, raw_runtime_files_written=False,
                          fabricated_addresses_are_never_dereferenced=True,
                          negative_caller_controls_are_synthetic_status_perturbations=True,
                          varied_unconstrained_scratch_bytes_per_staged_model_record=416,
                          summary=synthetic_summary),
    closed_findings=[dict(id='actual-phase-counters-before-fallible-journal',
                         original_revision=identity(OLD), fixed_revision=identity(HOST),
                         defect='Revision 1 undercounted an already returned entry, already fsynced raw record, or verified category if its later journal write failed.',
                         resolution='Revision 2 records each completed fact in memory before the fallible RETURN, RAW, or VERIFIED journal emission; failure capture can retain those facts.',
                         source_AST_fault_tests=fault_results,
                         actual_function_in_tests='Python marker stub only, no C or HIA code')],
    manual_source_review=[
        dict(area='deferred-commit-provider-witness', conclusion='Three complete provider-source mutations cover normal -22 formatter refusal and both full-u64 2^32 provider returns after private consumption. The live 128-byte ledger and public 256 bytes must remain identical, followed by original graph reuse of the same three roots without private reset, then stale and fresh ECHILD requests.'),
        dict(area='owned-buffer-and-full-observation', conclusion='All roots own their complete allocation, declared lengths never exceed allocation lengths, six pointer/length words describe three buffers, complete before/after guards and payloads are archived, and every retained root including private scratch has exact byte/address continuity. No partial or user-controlled physical memory is involved.'),
        dict(area='raw-before-semantic-assertions', conclusion='Function return is counted immediately; full raw record is written, flushed, and fsynced before continuity, public/private protocol, provider, or fresh source/text assertions. Raw and verified counters now retain completed facts if later journal emission raises.'),
        dict(area='complete-controlled-object-graphs', conclusion='Every controlled graph replaces exactly one complete object in the original five-object graph, keeps the other four identities, rechecks object/link metadata, all nine exports, complete object text ranges, and fresh stack measurements. All 14 variants remain isolated control graphs, not qualified production replacements.'),
        dict(area='saved-reconstruction', conclusion='The saved verifier regenerates seed/inventory/model/control/source plans, hashes original artifacts, checks the original native report without rebasing, walks exact ATTEMPT/RETURN/RAW/VERIFIED sequences and raw-record digests, recomputes bytes and private witnesses, rejects extra records, and rederives counters and summary. Full native/artifact verification was reviewed but not invoked in this source peer.'),
        dict(area='source-and-text-freshness', conclusion='Before and after each planned host entry the current source closure is checked against its saved copy, both current host/builder Python sources are AST reparsed, and the whole loaded .text is compared to disk. The builder binds compiler inputs. The host itself does not pin the Python executable; an outer execution entry must bind that tool if required.')],
    open_blockers=[],
    coverage_boundaries=[
        'Source review plus stdlib-only AST-extracted models only; neither host campaign, preparation CLI, build CLI, saved CLI, nor full verify_saved was invoked.',
        'Valid model ledgers use child PID 29. Dedicated valid child PID 1 and INT32_MAX composition cases are not part of this 1826-case plan.',
        'The campaign has fresh bad-shape/tail cases and reused success/stale/headroom histories; it has no dedicated success-then-bad-shape or success-then-bad-tail retained-root history.',
        'Python executable SHA binding belongs to an outer execution driver and is not supplied by this host source itself.',
        'Private normal-step scratch 512..927 is intentionally not a public ABI expectation, but all its actual bytes must be retained and replayed across reuse.',
        'Ordinary complete owned buffers only; no default syscall, usercopy, UID or task authentication, Linux copyout, concurrency, fault rollback, or full Linux qualification.'],
    execution=dict(HIA_compiler_invocations=0, C_compiler_invocations=0, native_entry_attempts=0,
                   native_entry_returns=0, component_calls=0, h_calls=0, Git_writes=0,
                   host_campaigns=0, CI_runs=0, runtime_qualified=False, full_linux_acceptance='HOLD'),
    checker=identity(Path(__file__)))
OUT.mkdir(parents=True, exist_ok=True)
(OUT/'reviewed-source').mkdir(exist_ok=True)
for name, path in [('revision1-host.py', OLD), ('revision2-host.py', HOST)]:
    with (OUT/'reviewed-source'/name).open('xb') as stream:
        stream.write(path.read_bytes())
patch = ''.join(difflib.unified_diff(texts[OLD].splitlines(keepends=True), texts[HOST].splitlines(keepends=True),
                                   fromfile='revision1-host.py', tofile='revision2-host.py'))
with (OUT/'reviewed-counter-order-fix.patch').open('x') as stream:
    stream.write(patch)
report_path = OUT/'independent-host-source-review.json'
with report_path.open('x') as stream:
    json.dump(report, stream, sort_keys=True, indent=2); stream.write('\n')
print(json.dumps(dict(status=report['status'], report=identity(report_path),
                      normal_cross=cross_normal, formatter_cross=cross_formatter,
                      synthetic_records=len(rows), comparator_rejections=994,
                      counter_fault_checks=len(fault_results), native_entries=0), sort_keys=True))
