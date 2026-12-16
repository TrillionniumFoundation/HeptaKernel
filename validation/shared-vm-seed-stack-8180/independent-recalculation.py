#!/usr/bin/env python3
"""Independent read-only byte/report review; no target modules are imported."""
import ast
import hashlib
import json
import re
import struct
from pathlib import Path

BASE = Path('/tmp/heptakernel-8180')
REPORT = BASE / 'results/shared-vm-seed-component-stack-v1/report.json'
DEST = BASE / 'independent-cross-reviews/shared-vm-seed-stack-static-review.json'


def identity(path):
    data = Path(path).read_bytes()
    return {'path': str(Path(path).resolve()), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    raw = REPORT.read_bytes()
    r = json.loads(raw)
    assert identity(REPORT)['git_blob'] == '3e2cdad058f60d9b143fd4261a0685c216db9a79'
    assert r['status'] == 'PASS'
    inventory = r['input_tool_output_inventory']
    assert len(inventory) == 90
    assert len({row['path'] for row in inventory}) == 90
    for row in inventory:
        assert identity(row['path']) == row, row['path']
    assert r['compile_receipt']['CI_attestation'] is False
    assert r['compile_receipt']['source_input_count'] == 23
    assert r['compile_receipt']['compiler_input_count'] == 43
    assert r['compile_receipt']['artifact_count'] == 77
    cr = json.loads(Path(r['compile_receipt']['report']['path']).read_bytes())
    crroot = Path(r['compile_receipt']['report']['path']).parent
    assert {p.relative_to(crroot).as_posix() for p in crroot.rglob('*') if p.is_file()} == set(cr['artifact_inventory']) | {'report.json'}
    assert all(not p.is_symlink() for p in crroot.rglob('*'))
    for rel, row in cr['artifact_inventory'].items():
        p = crroot / rel
        actual = identity(p)
        assert all(actual[k] == row[k] for k in ('bytes', 'sha256', 'git_blob'))
        assert p.stat().st_mode & 0o777 == row['mode']
    obj = Path(r['compile_receipt']['original_object']['path']).read_bytes()
    assert all((crroot / f'compile-{i}.stdout').read_bytes() == obj for i in (1, 2))
    assert all((crroot / f'compile-{i}.stderr').read_bytes() == b'' for i in (1, 2))
    assert len(cr['commands']) == 3 and all(c['exit_code'] == 0 for c in cr['commands'])
    header = struct.unpack_from('<HHIQQQIHHHHHH', obj, 16)
    shoff, count, shstr = header[5], header[11], header[12]
    assert count == 8 and shstr == 4 and shoff + 64 * count == len(obj)
    rows = [struct.unpack_from('<IIQQQQIIQQ', obj, shoff + i * 64) for i in range(count)]
    names = obj[rows[shstr][4]:rows[shstr][4] + rows[shstr][5]]
    sections = {}
    for row in rows:
        end = names.index(b'\0', row[0])
        name = names[row[0]:end].decode('ascii')
        sections[name] = obj[row[4]:row[4] + row[5]]
    assert list(sections) == ['', '.text', '.symtab', '.strtab', '.shstrtab', '.note.GNU-stack', '.rela.text', '.hia.abi']
    text, metadata = sections['.text'], sections['.hia.abi']
    assert text.hex() == r['complete_original_text_hex']
    assert len(text) == 38431 and digest(text) == '4905f4d2cf11afeef0eac519510665c3a8aa10c016190ba783ee40ea71401348'
    assert len(metadata) == 352 and metadata[:32] == b'HIALVW01' + struct.pack('<QQQ', 1, 1, 320)
    export = b'native_disk_init_shared_vm_seed'
    record = metadata[32:]
    assert struct.unpack_from('<5Q', record) == (2, len(export), 3, 3, 14)
    assert struct.unpack_from('<16Q', record, 40) == (6, 7, 1) + (0,) * 13
    assert record[168:296] == export + b'\0' * (128 - len(export))
    assert struct.unpack_from('<3Q', record, 296) == (2, 0, 1)
    assert struct.unpack_from('<IBBHQQ', sections['.symtab'], 48) == (1, 18, 0, 1, 38340, 91)
    assert sections['.rela.text'] == sections['.note.GNU-stack'] == b''
    decoded = json.loads(Path(r['disassembly']['decoded_instructions']['path']).read_bytes())
    assert len(decoded) == 5987
    by_address = {i['address']: i for i in decoded}
    assert len(by_address) == len(decoded)
    cursor = 0
    for i in decoded:
        encoded = bytes.fromhex(i['raw_hex'])
        assert i['address'] == cursor and 0 < len(encoded) <= 15
        assert text[cursor:cursor + len(encoded)] == encoded
        cursor += len(encoded)
    assert cursor == len(text)
    stack = r['stack']
    frames = stack['functions']
    starts = [f['start'] for f in frames]
    assert len(starts) == 16 and starts == sorted(set(starts)) and starts[0] == 0 and starts[-1] == 38340
    ends = dict(zip(starts, starts[1:] + [len(text)]))
    name_by_start = {f['start']: f['name'] for f in frames}
    def owner(address):
        return next(s for s in reversed(starts) if s <= address)
    calls, branches, traps = [], [], []
    own_frames, local_calls, reached = {}, {}, set()
    for start in starts:
        assert text[start:start + 4] == b'\x55\x48\x89\xe5'
        cursor, debt, chunks, probes = start + 4, 8, [], []
        while text[cursor:cursor + 3] == b'\x48\x81\xec':
            n = int.from_bytes(text[cursor + 3:cursor + 7], 'little')
            assert 0 < n <= 4096 and n % 8 == 0
            debt += n
            chunks.append({'address': cursor, 'bytes': n, 'debt_after': debt, 'raw_hex': text[cursor:cursor + 7].hex()})
            cursor += 7
            if text[cursor:cursor + 4] == b'\x48\x8b\x04\x24':
                probes.append({'address': cursor, 'bytes': 8, 'debt': debt})
                cursor += 4
        assert chunks
        frame = next(f for f in frames if f['start'] == start)
        assert frame['own_frame_bytes'] == debt and frame['allocation_chunks'] == chunks and frame['stack_probe_reads'] == probes
        assert frame['text_sha256'] == digest(text[start:ends[start]])
        own_frames[start], local_calls[start] = debt, []
        todo, visited, returns = [start], set(), 0
        while todo:
            address = todo.pop()
            if address in visited:
                continue
            assert owner(address) == start and address in by_address
            visited.add(address)
            ins = by_address[address]
            encoded = bytes.fromhex(ins['raw_hex'])
            following = address + len(encoded)
            assert following <= ends[start]
            op = ins['operation']
            if op == 'call':
                assert len(encoded) == 5 and encoded[0] == 0xe8
                target = following + int.from_bytes(encoded[1:], 'little', signed=True)
                assert target in starts[:-1]
                calls.append((address, target, start))
                local_calls[start].append((address, target))
            elif op == 'jmp' or op.startswith('j'):
                if encoded[0] in (0xe9, 0xeb) or len(encoded) == 2 and 0x70 <= encoded[0] <= 0x7f:
                    assert len(encoded) == (5 if encoded[0] == 0xe9 else 2)
                    disp = int.from_bytes(encoded[1:], 'little', signed=True)
                else:
                    assert len(encoded) == 6 and encoded[0] == 0x0f and 0x80 <= encoded[1] <= 0x8f
                    disp = int.from_bytes(encoded[2:], 'little', signed=True)
                target = following + disp
                assert target in by_address and owner(target) == start
                branches.append((address, target, op, start, ins['raw_hex']))
                todo.append(target)
                if op == 'jmp':
                    continue
            elif op == 'ud2':
                assert encoded == b'\x0f\x0b'
                traps.append(address)
                continue
            elif op == 'ret':
                assert encoded == b'\xc3' and text[address - 1] == 0xc9
                returns += 1
                continue
            todo.append(following)
        assert visited == {a for a in by_address if start <= a < ends[start]}
        assert len(visited) == frame['instructions'] and returns == frame['return_sites']
        reached.update(visited)
    calls.sort()
    assert reached == set(by_address) and len(calls) == 115 and len(branches) == 149 and len(traps) == 32
    assert [(c['address'], c['target'], c['caller']) for c in stack['calls']] == calls
    assert sorted((b['address'], b['target'], b['operation'], b['function'], b['raw_hex']) for b in stack['direct_branches']) == sorted(branches)
    assert [t['address'] for t in stack['trap_boundaries']] == sorted(traps)
    source = (crroot / 'inputs/source/src/disk_init_shared_vm_seed.hepta').read_text()
    graph, current = {}, None
    for line in source.splitlines():
        m = re.match(r'^fn ([A-Za-z_][A-Za-z_0-9]*)\(', line)
        if m:
            current = m[1]
            graph[current] = []
        elif line == 'end':
            current = None
        m = re.search(r' = call\(.*\) (\{.*\})$', line)
        if m:
            graph[current].append(json.loads(m[1])['function'])
    assert len(graph) == 15 and sum(map(len, graph.values())) == 114
    assert graph == r['source_graph']['call_graph']
    for start in starts[:-1]:
        actual = [name_by_start[target] for _, target in sorted(local_calls[start])]
        assert actual == graph[name_by_start[start]]
    bounds, active = {}, set()
    def bound(start):
        assert start not in active
        if start in bounds:
            return bounds[start]
        active.add(start)
        peak = own_frames[start]
        for address, child in local_calls[start]:
            peak = max(peak, own_frames[start] + 8 + bound(child))
        active.remove(start)
        bounds[start] = peak
        return peak
    root_bound = bound(starts[-1])
    assert len(bounds) == 16 and root_bound == 12872
    for frame in frames:
        assert frame['bytes'] == bounds[frame['start']]
        for c in frame['calls']:
            assert c['caller_debt'] == own_frames[frame['start']]
            assert c['bound'] == own_frames[frame['start']] + 8 + bounds[c['target']]
    assert stack['component_bound_bytes'] == root_bound
    assert stack['incoming_call_return_address_bytes'] == 8 and stack['incoming_call_inclusive_bytes'] == 12880
    assert stack['required_standalone_capacity_bytes'] == 3 * (root_bound + 8) + 4096 == 42736
    analyzer = ast.parse(Path(r['analyzer_loading']['original_source']['path']).read_bytes())
    wanted = r['analyzer_loading']['selected_nodes']
    found = []
    for n in analyzer.body:
        name = n.name if isinstance(n, (ast.ClassDef, ast.FunctionDef)) else n.targets[0].id if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) else '__future__.annotations' if isinstance(n, ast.ImportFrom) and n.module == '__future__' else None
        if name in {x['name'] for x in wanted}:
            observed = {'name': name, 'source_line': n.lineno, 'source_end_line': n.end_lineno, 'unchanged_AST_sha256': digest(ast.dump(n, include_attributes=False).encode())}
            assert observed == wanted[len(found)]
            found.append(n)
    assert len(found) == 17 and digest(ast.dump(ast.Module(body=found, type_ignores=[]), include_attributes=False).encode()) == r['analyzer_loading']['complete_selected_AST_sha256']
    for path in (r['checker']['path'], r['verified_analysis_core']['path']):
        ast.parse(Path(path).read_bytes())
    for key in ('subject_entries_executed', 'native_prelink_entries_executed', 'native_libraries_loaded', 'compiler_invocations', 'linker_invocations', 'guest_executions', 'privileged_subject_executions', 'new_objdump_invocations'):
        assert r[key] == 0
    assert r['full_runtime_stack_qualified'] is False and r['runtime_activation'] is False and r['full_linux_acceptance'] == 'HOLD'
    result = {'schema': 'heptakernel.shared-vm-seed-component-stack-independent-static-review.v1', 'status': 'PASS',
              'reviewed_checker': r['checker'], 'original_report': identity(REPORT),
              'independent_checks': {'complete_ledger_files_reread': 90, 'compile_artifact_files': 77,
                'compile_source_inputs': 23, 'compile_compiler_inputs': 43, 'complete_text_bytes': len(text),
                'decoded_instructions': len(decoded), 'functions': 16, 'source_local_calls': 114,
                'machine_direct_calls_including_wrapper': len(calls), 'direct_branches': len(branches),
                'trap_boundaries': len(traps), 'metadata_bytes': len(metadata), 'parameter_types': [6, 7, 1],
                'machine_argument_words': 5, 'result_type': 3, 'effects': 14,
                'original_Analyzer_selected_AST_nodes': len(found), 'frame_allocations_rederived_from_original_bytes': True,
                'all_source_call_orders_match_original_encoded_targets': True,
                'all_function_CFG_spans_covered': True, 'all_function_call_peak_equations_rederived': True},
              'bound_bytes': {'SysV_entry_excluding_incoming_return_address': root_bound,
                'incoming_return_address': 8, 'incoming_call_inclusive': root_bound + 8,
                'original_3x_plus_4096_standalone_policy': 42736},
              'manual_static_review': {'unsupported_stack_effects_and_inconsistent_merges_fail_closed': True,
                'RET_requires_zero_local_debt_and_has_no_extra_positive_allocation': True,
                'each_local_CALL_push_is_counted_once': True,
                'each_selected_Python_module_executes_only_verified_analysis_source_bytes': True,
                'unverified_PASS_report_removed_on_failure': True,
                'single_local_compile_receipt_not_dual_CI_qualification': True,
                'recorded_objdump_rendering_remains_trusted': True},
              'review_execution': {'target_modules_imported': 0, 'checkers_run': 0, 'Analyzer_calls': 0,
                'objdump_invocations': 0, 'compiler_invocations': 0, 'linker_invocations': 0,
                'source_or_native_subject_entries': 0, 'library_loads': 0, 'guest_executions': 0, 'refs_updated': 0},
              'limitations': ['Syntactic CFG allocation bound only; no instruction value or whole CPU semantics claim.',
                'UD2 stops before exception-entry debt; unknown stack probe values are not assumed initialized.',
                'Valid stable disjoint roots and sufficiently backed exclusively owned stack remain caller preconditions.',
                'Original objdump mnemonics/operands and unchanged narrow Analyzer are trusted; direct control byte targets were independently reread.',
                'No enclosing boot debt, v2 initialization, current-task/MM authority or runtime activation established.'],
              'findings': []}
    DEST.parent.mkdir(parents=True, exist_ok=True)
    encoded = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    DEST.write_bytes(encoded)
    assert DEST.read_bytes() == encoded
    print(json.dumps(identity(DEST), sort_keys=True))


if __name__ == '__main__':
    main()
