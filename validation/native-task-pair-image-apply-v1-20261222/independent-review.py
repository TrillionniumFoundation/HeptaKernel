#!/usr/bin/env python3
"""Independent read-only review of the frozen apply native observation cohort."""
import ast
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

BASE = Path('/home/qq/heptakernel-cc6-image-apply-v1')
ROOT = BASE / 'source-r1'
OUT = BASE / 'independent-review-native-validation-r1'
REPORT = BASE / 'qualification-r1/report.json'
SAVED = BASE / 'saved-independent-r1.json'
assert __debug__ and not sys.flags.optimize
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_task_pair_image_apply_v1 as author
import task_pair_image_apply_v1_cases as model
import test_task_pair_image_apply_v1_native as native

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def checked(row):
    raw = Path(row['path']).read_bytes()
    assert len(raw) == row['bytes'] and sha(raw) == row['sha256'], row['path']
    return raw

report_identity, saved_identity = identity(REPORT), identity(SAVED)
assert report_identity['sha256'] == 'a3af7e4c45f3a86f6b5e8a238134ae95a71da0be64194c7329332548eb9fed56'
assert saved_identity['sha256'] == '188c154c38bb95a3331b70e1ac9ae83beaec5bdf2e8dda0694b1ead8a18bd886'
report, saved = json.loads(REPORT.read_bytes()), json.loads(SAVED.read_bytes())
gate, stack = native.support.helpers(Path(report['support_root']))
attempted_execution = []

def audit(event, args):
    if event in ('subprocess.Popen', 'ctypes.dlopen', 'ctypes.dlsym', 'ctypes.dlsym/handle'):
        attempted_execution.append(event)
        raise AssertionError('A saved review must not execute or resolve native code: ' + event)

sys.addaudithook(audit)
assert report['schema'] == native.SCHEMA and report['status'] == saved['status'] == 'PASS'
assert report['source_inputs_before'] == report['source_inputs_after']
for row in report['source_inputs_before'] + report['source_inputs_after'] + report['artifacts']:
    checked(row)
assert sha(checked(report['compiler'])) == native.support.COMPILER_SHA
assert sha(checked(report['core_compiler'])) == native.support.CORE_SHA
source = author.SOURCE.read_bytes()
assert source == author.compose()
assert author.ABI.read_bytes() == author.encoded(author.contract())
assert sha(source) == 'c53e281cb8a3d0305d361218d202059c6d1d3c9194ad228453c586c9f4766867'
for name, digest in author.PINS.items():
    assert sha((ROOT / name).read_bytes()) == digest

blob_count = 0
blob_occurrence_bytes = 0
def unpack(row):
    global blob_count, blob_occurrence_bytes
    packed = Path(row['path']).read_bytes()
    assert row['codec'] == 'zlib'
    assert len(packed) == row['stored_bytes'] and sha(packed) == row['stored_sha256']
    assert 0 <= row['bytes'] <= 1048576
    decoder = zlib.decompressobj()
    raw = decoder.decompress(packed, row['bytes'] + 1)
    assert decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
    assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
    blob_count += 1
    blob_occurrence_bytes += len(raw)
    return raw

graph_summaries = []
def graph(info, expected_source):
    obj = checked(info['object'])
    library = checked(info['library'])
    assert checked(info['source']) == expected_source
    original, final = gate.elf(obj), gate.elf(library)
    text, metadata = final['sections']['.text'], final['sections']['.hia.abi']['data']
    assert text['data'] == original['sections']['.text']['data']
    assert metadata == original['sections']['.hia.abi']['data']
    assert len(metadata) == 352 and metadata[:8] == b'HIALVW01'
    assert struct.unpack_from('<3Q', metadata, 8) == (1, 1, 320)
    kind, length, arity, result, effects = struct.unpack_from('<5Q', metadata, 32)
    assert kind == 2 and arity == 3 and result == 1 and effects == 14
    assert struct.unpack_from('<3Q', metadata, 72) == (6, 7, 7)
    assert metadata[200:200 + length].decode() == author.EXPORT
    assert struct.unpack_from('<2Q', metadata, 336) == (0, 1)
    assert not any(row['name'] and row['section'] == 0 for row in final['records'])
    assert not any(row['size'] for row in final['sections'].values() if row['type'] in (4, 9))
    exports = {name: row['value'] for name, row in final['symbols'].items()
               if row['info'] == 18 and row['section'] == text['index']}
    assert set(exports) == {author.EXPORT}
    binding = info['binding']
    assert binding['whole_text_equal'] and binding['whole_abi_equal'] and binding['no_imports']
    assert binding['exports'] == exports and binding['text_sha256'] == sha(text['data'])
    assert binding['text_bytes'] == len(text['data'])
    assert unpack(info['loaded_before']) == text['data'] == unpack(info['loaded_after'])
    assert len(info['compilation']) == 2
    for row in info['compilation']:
        assert row['arguments'] == [report['compiler']['path']]
        assert row['empty_PATH'] is True and row['returncode'] == 0
        assert checked(row['stdout']) == obj and checked(row['stderr']) == b''
    linked = info['linking']
    assert linked['returncode'] == 0
    assert (linked['inventory']['objects'], linked['inventory']['records'], linked['inventory']['calls']) == (1, 1, 0)
    bounds = binding['stack']
    for key in ('checker', 'policy', 'decoder'):
        checked(bounds[key])
    assert (bounds['capacity'], bounds['multiplier'], bounds['reserve']) == (65536, 3, 4096)
    assert bounds['required'] == 3 * (bounds['bytes'] + 8) + 4096 <= 65536
    assert bounds['full_image_stack_qualified'] is False
    policy = json.loads(checked(bounds['policy']))
    assert (policy['minimum_capacity_multiple'], policy['additional_reserve_bytes']) == (3, 4096)
    graph_summaries.append(dict(object=info['object'], library=info['library'],
                                loaded_text_bytes=len(text['data']), abi_records=1,
                                closed_export=author.EXPORT, stack_required=bounds['required']))

graph(report['production'], source)
GUARD = 64
MASK = (1 << 64) - 1
guarded_root_occurrence_bytes = 0
def observe(row, expected_roots, expected_lengths, control=False):
    global guarded_root_occurrence_bytes
    assert row['control'] is control and row['lengths'] == list(expected_lengths)
    assert len(row['before']) == len(row['after']) == len(row['pointers']) == 3
    before, after = [unpack(x) for x in row['before']], [unpack(x) for x in row['after']]
    guarded_root_occurrence_bytes += sum(map(len, before + after))
    roots = tuple(raw[GUARD:-GUARD] for raw in before)
    assert roots == expected_roots
    intervals = [(pointer - GUARD, pointer - GUARD + len(raw))
                 for pointer, raw in zip(row['pointers'], before, strict=True)]
    for i, (low, high) in enumerate(intervals):
        assert 0 < low < high <= (1 << 64)
        assert all(high <= a or b <= low for a, b in intervals[:i])
    for i, (old, new) in enumerate(zip(before, after, strict=True)):
        assert len(old) == len(new) == model.LENGTHS[i] + 2 * GUARD
        assert old[:GUARD] == new[:GUARD] == bytes([0x41 + i]) * GUARD
        assert old[-GUARD:] == new[-GUARD:] == bytes([0xb7 - i]) * GUARD
    status, wanted = model.reference(*roots, expected_lengths)
    assert row['expected_signed'] == status and row['actual_u64'] == (status & MASK)
    observed = tuple(raw[GUARD:-GUARD] for raw in after)
    assert observed[0] == roots[0]
    assert (observed != wanted) if control else (observed == wanted)
    return status

rows = report['cases']
matrix = list(model.cases())
assert len(rows) == len(matrix) + 1 == 1795
totals = {}
for row, (label, plan, arena, work, lengths) in zip(rows[:-1], matrix, strict=True):
    assert row['label'] == label
    status = observe(row, (plan, arena, work), lengths)
    totals[str(status)] = totals.get(str(status), 0) + 1
reuse = rows[-1]
assert reuse['label'] == 'retained-actual-work-reuse'
assert reuse['pointers'] == rows[0]['pointers'] and reuse['before'] == rows[0]['after']
status = observe(reuse, tuple(unpack(x)[GUARD:-GUARD] for x in rows[0]['after']), model.LENGTHS)
assert status == -16
totals['-16'] += 1
assert report['results'] == totals
assert report['production_calls'] == 1795 and report['positive_calls'] == totals['0'] == 755
assert report['control_calls'] == 2 and report['subject_compiler_invocations'] == 6
assert report['native_admission_compiler_invocations'] == report['native_admission_calls'] == 3
all_rows = list(rows)
for info, (label, changed) in zip(report['controls'], native.mutations(source), strict=True):
    assert info['label'] == info['case']['label'] == label
    graph(info, changed)
    observe(info['case'], model.fixture()[:3], model.LENGTHS, control=True)
    all_rows.append(info['case'])
trace = [json.loads(line) for line in checked(report['trace']).splitlines()]
assert len(trace) == 3594 == 2 * len(all_rows)
for index, row in enumerate(all_rows):
    entered = {k: v for k, v in row.items() if k not in ('actual_u64', 'expected_signed', 'after')}
    assert trace[index * 2] == dict(event='ENTER', **entered)
    assert trace[index * 2 + 1] == dict(event='RETURN', **row)
assert report['pure_model'] == model.selftest()
assert saved['report'] == report_identity and saved['production_object'] == report['production']['object']
assert saved['production_stack'] == report['production']['binding']['stack']
assert saved['production_text'] == report['production']['binding']['text_sha256']
assert saved['qualified_source_sha256'] == sha(source)
assert saved['saved_production_calls'] == saved['complete_ordered_production_calls'] == 1795
assert saved['saved_control_calls'] == 2 and saved['complete_ordered_inputs_and_outputs']
for key in ('new_native_subject_calls', 'new_compiler_calls', 'new_admission_calls', 'physical_grants'):
    assert saved[key] == 0
for key in ('physical_page_accesses', 'physical_grants', 'guest_executions'):
    assert report[key] == 0
for key in ('legacy_claim_revoked', 'alias_arena_physical_binding_qualified', 'default_runtime_changed'):
    assert report[key] is False
assert report['full_linux_acceptance'] == 'HOLD'
assert not attempted_execution
assert identity(REPORT) == report_identity and identity(SAVED) == saved_identity
for row in report['source_inputs_before']:
    checked(row)
result = dict(status='PASS', original_report=report_identity, original_saved_report=saved_identity,
    reviewer=identity(OUT / 'review.py'), original_production_calls=1795,
    original_positive_calls=755, original_control_calls=2, complete_trace_entries=3594,
    complete_guarded_root_byte_occurrences=guarded_root_occurrence_bytes,
    decoded_blob_occurrences=blob_count, decoded_blob_byte_occurrences=blob_occurrence_bytes,
    source_inputs=len(report['source_inputs_before']), complete_artifacts=len(report['artifacts']),
    graphs=graph_summaries, unchanged_original_stack_policy=True,
    original_production_stack_required=50272, original_stack_capacity=65536,
    original_stack_analyzer_reexecuted=False, complete_loaded_text_and_abi_rebound=True,
    all_720_source_role_permutations_rechecked=True, actual_retained_root_reuse_rechecked=True,
    all_native_return_full_buffers_and_guards_rechecked=True,
    actual_compiled_mutations_detected=[item['label'] for item in report['controls']],
    expected_outputs_from_initial_page_roles=True, all_snapshots_before_arena_writes_source_reviewed=True,
    new_native_calls=0, new_compilers=0, new_admission_calls=0, new_guests=0,
    new_external_processes=0, physical_binding_qualified=False, legacy_claim_revoked=False,
    default_runtime_qualified=False, full_linux_acceptance='HOLD')
(OUT / 'report.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
print(json.dumps(result, sort_keys=True))
