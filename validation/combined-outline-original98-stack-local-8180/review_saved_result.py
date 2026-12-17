#!/usr/bin/env python3
"""Independent full-byte and integer cross-checks of saved stack outputs."""
from pathlib import Path
import hashlib
import json
import struct

TASK = Path('/workspace/scratch/8180d1087e74/stack-local-work')

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def read_json(path):
    raw = path.read_bytes()
    return raw, json.loads(raw)

restored_raw, restored = read_json(TASK / 'input-restoration.json')
result_raw, result = read_json(TASK / 'local-invocation/result.json')
raw, report = read_json(TASK / 'actual-analysis/report.json')
assert identity(raw) == {'bytes': 1903545, 'git_blob': '2bc7c75fbdc1648cfe7b6425e3c73a2c1da99c26',
                         'sha256': '3cc4481750038bd7c3803d81cbe0c5a82ffe9e3a6473bb917ba89130149d83bd'}
assert result['exit_code'] == 0 and result['timed_out'] is False and result['child_process_starts'] == 1
assert report['status'] == 'PASS' and report['files_reread'] == 127
for stream in ('stdout', 'stderr'):
    assert identity((TASK / 'local-invocation' / stream).read_bytes()) == result[stream]
assert result['stderr']['bytes'] == 0
summary = json.loads((TASK / 'local-invocation/stdout').read_bytes())
assert summary['report'] == identity(raw) and summary['status'] == 'PASS'
ledger = report['input_and_saved_output_identities']
assert len(ledger) == 127
for path, row in ledger.items():
    assert path == row['path']
    p = Path(path)
    assert p.is_file() and not p.is_symlink()
    assert identity(p.read_bytes()) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}
for row in restored['roles']:
    p = Path(row['path'])
    assert p.stat().st_mode & 0o777 == row['mode'] == 0o600
    assert ledger[str(p)] == {'path': str(p), **{k: row[k] for k in ('bytes', 'sha256', 'git_blob')}}
image = (TASK / 'inputs/link/analysis.elf').read_bytes()
assert image[:6] == b'\x7fELF\x02\x01'
header = struct.unpack_from('<16sHHIQQQIHHHHHH', image)
assert header[1:4] == (3, 62, 1) and header[8] == header[11] == 64
sections = [struct.unpack_from('<IIQQQQIIQQ', image, header[6] + i * 64) for i in range(header[12])]
strings = sections[header[13]]
names = image[strings[4]:strings[4] + strings[5]]
by_name = {names[s[0]:names.index(b'\0', s[0])].decode('ascii'): s for s in sections}
section = by_name['.text']
text = image[section[4]:section[4] + section[5]]
assert section[3] == report['disassembly']['text_base'] == 8192
assert len(text) == report['disassembly']['complete_text_bytes'] == 2501746
decoded_raw = (TASK / 'actual-analysis/decoded-instructions.jsonl').read_bytes()
assert identity(decoded_raw) == {k: report['disassembly']['decoded_transcript'][k]
                                 for k in ('bytes', 'sha256', 'git_blob')}
decoded = {}
cursor = section[3]
for line in decoded_raw.splitlines():
    row = json.loads(line)
    assert set(row) == {'address', 'raw_hex', 'operation', 'operands'}
    octets = bytes.fromhex(row['raw_hex'])
    assert row['address'] == cursor and 0 < len(octets) <= 15
    assert text[cursor - section[3]:cursor - section[3] + len(octets)] == octets
    decoded[cursor] = (row, octets)
    cursor += len(octets)
assert cursor == section[3] + len(text) and len(decoded) == 389580
stack = report['stack']
functions = {r['start']: r for r in stack['functions']}
assert len(functions) == len(stack['functions']) == 250
owned = set()
call_count = 0
for start, function in functions.items():
    addresses = set(function['cfg_addresses'])
    assert len(addresses) == len(function['cfg_addresses']) == function['instructions']
    assert not (owned & addresses) and addresses <= decoded.keys() and start in addresses
    owned |= addresses
    assert sum(len(decoded[a][1]) for a in addresses) == function['instruction_bytes']
    assert function['mode'] == 'native' and function['chain'][0] == start
    for call in function['calls']:
        addr, target = call['address'], call['target']
        assert addr in addresses and target in functions
        instruction, octets = decoded[addr]
        assert instruction['operation'] == 'call' and len(octets) == 5 and octets[0] == 0xe8
        assert addr + 5 + int.from_bytes(octets[1:], 'little', signed=True) == target
        assert call['bound'] == call['caller_debt'] + 8 + functions[target]['bytes']
        assert call['bound'] <= function['bytes']
        call_count += 1
    if len(function['chain']) > 1:
        assert any(c['target'] == function['chain'][1] and c['bound'] == function['bytes']
                   for c in function['calls'])
        assert function['chain'][1:] == functions[function['chain'][1]]['chain']
assert len(owned) == stack['analyzed_reachable_instructions'] == 68382
assert call_count == stack['analyzed_direct_call_sites'] == 1287
assert all(r['address'] not in owned for r in stack['decoded_other_control_operations_outside_analyzed_closure'])
root_rows = []
for root in stack['roots']:
    entry = root['entry_address']
    assert report['independent_link_readback']['entry_addresses'][root['export']] == entry
    assert root['component_bound_bytes'] == functions[entry]['bytes']
    assert root['incoming_call_inclusive_bytes'] == root['component_bound_bytes'] + 8
    required = 3 * root['incoming_call_inclusive_bytes'] + 4096
    assert root['required_standalone_capacity_bytes'] == required
    pending, closure = [entry], set()
    while pending:
        at = pending.pop()
        if at in closure:
            continue
        closure.add(at)
        pending.extend(c['target'] for c in functions[at]['calls'])
    assert closure == set(root['function_entries']) and len(closure) == root['reachable_functions']
    assert sum(functions[a]['instructions'] for a in closure) == root['reachable_instructions']
    assert sum(len(functions[a]['calls']) for a in closure) == root['direct_call_sites']
    for capacity in root['capacities']:
        assert capacity['component_only_margin_bytes'] == capacity['bytes'] - required
        assert capacity['component_only_policy_fits'] is (required <= capacity['bytes'])
        assert capacity['full_runtime_qualified'] is False
    assert root['actual_external_caller_debt_included'] is False and root['exceptions_and_interrupts_included'] is False
    root_rows.append({k: root[k] for k in ('export', 'component_bound_bytes',
                      'incoming_call_inclusive_bytes', 'required_standalone_capacity_bytes', 'capacities')})
assert len(root_rows) == 5 and max(r['required_standalone_capacity_bytes'] for r in root_rows) == 64576
assert report['runtime_activation'] is False and report['whole_boot_stack_qualified'] is False
assert report['whole_syscall_stack_qualified'] is False and report['full_linux_acceptance'] == 'HOLD'
assert stack['recursive_calls'] == stack['unknown_reachable_stack_effects'] == stack['inconsistent_stack_merges'] == 0
for name in ('compiler_invocations', 'linker_invocations', 'subject_entries', 'guest_executions',
             'native_libraries_loaded', 'provider_entries', 'source_interpreter_entries', 'new_readonly_tool_processes'):
    assert report[name] == 0
observation = {'schema': 'heptakernel.original98-local-stack-root-saved-data-check.v1',
    'status': 'COMPLETE_SAVED_RESULT_BYTE_AND_INTEGER_CHECKS_PASS',
    'original_report': identity(raw), 'decoded_transcript': identity(decoded_raw),
    'original_invocation': identity(result_raw), 'original_input_restoration': identity(restored_raw),
    'complete_ledger_entries_reread': 127, 'all126_original_inputs_modes_unchanged': True,
    'independently_bound_decoded_instruction_records': len(decoded), 'whole_image_text_bytes': len(text),
    'reported_function_CFG_sets_checked': len(functions), 'reachable_instruction_union': len(owned),
    'independently_decoded_E8_call_edges_and_bound_sums': call_count,
    'five_independently_reconstructed_closures_and_policy_arithmetic': root_rows,
    'minimum_boot_component_margin_bytes': 65536 - 64576,
    'local_python': {'binary': result['python_binary'], 'version': result['python_version'], 'platform': result['platform']},
    'candidate_imports_or_executions_in_this_data_review': 0,
    'independent_reimplementation_of_Analyzer_stack_state_rules': False,
    'full_machine_value_semantics_or_runtime_safety_qualification': False,
    'GitHub_CI_result': None, 'blocking_findings': []}
out = json.dumps(observation, sort_keys=True, indent=2).encode() + b'\n'
with (TASK / 'root-saved-data-observation.json').open('xb') as f:
    f.write(out)
print(json.dumps({'status': observation['status'], 'observation': identity(out), 'roots': len(root_rows),
                  'whole_decoded_records': len(decoded), 'call_edges': call_count, 'boot_margin': 960}, sort_keys=True))
