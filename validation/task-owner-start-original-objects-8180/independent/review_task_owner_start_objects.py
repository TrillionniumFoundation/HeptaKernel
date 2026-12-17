#!/usr/bin/env python3
"""Read the saved four-object owner-start evidence without running its tools."""
from pathlib import Path
import ast
import hashlib
import json
import re
import struct

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
BASE = ROOT / 'task-owner-start-original-compile-01'
ADAPTER = ROOT / 'owner-start-compile-work/tools/check_disk_init_task_owner_start_objects.py'
HELPER = ROOT / 'independent-cross-reviews/review_shared_frame_candidate_graph.py'
OUTPUT = ROOT / 'independent-cross-reviews/task-owner-start-objects-independent-review.json'
ADAPTER_SHA = '24590b3657adaed8dc6cf97ad365460204974378243457afeec5b506bcb127e8'
REPORT_SHA = '45bd1ef7effa7bbea5fa257e6b1485a9461240fede73231ca951507c435ea269'
HELPER_SHA = 'd8ad26ea73dc59eabd5b774d7ac1f286ea568639f326adbdacba2b36fba71aa0'


def need(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def elf_tables(raw):
    """Read linked-image tables only; no executable mapping or entry."""
    h = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    need(h[0] == b'\x7fELF\x02\x01\x01' + bytes(9) and h[2:4] == (62, 1), 'ELF AMD64 identity')
    need(h[8] == 64 and h[11] == 64 and h[6] + 64 * h[12] == len(raw), 'section table extent')
    records = [struct.unpack_from('<IIQQQQIIQQ', raw, h[6] + i * 64) for i in range(h[12])]
    need(records[0] == (0,) * 10 and 0 < h[13] < len(records), 'null/name section')
    names_record = records[h[13]]
    names = raw[names_record[4]:names_record[4] + names_record[5]]

    def string(table, offset):
        need(0 <= offset < len(table), 'string offset')
        end = table.find(b'\0', offset)
        need(end >= offset, 'terminated string')
        return table[offset:end].decode('ascii')

    sections = {}
    for index, row in enumerate(records):
        name = string(names, row[0])
        need(name not in sections and row[4] <= len(raw) and row[5] <= len(raw) - row[4], 'section extent/name')
        sections[name] = {'index': index, 'type': row[1], 'flags': row[2], 'address': row[3],
                          'offset': row[4], 'size': row[5], 'link': row[6], 'info': row[7],
                          'align': row[8], 'stride': row[9], 'data': raw[row[4]:row[4] + row[5]]}
    symbols = {}
    sym = sections['.symtab']
    need(sym['type'] == 2 and sym['stride'] == 24 and sym['size'] % 24 == 0, 'symbol table')
    strings = next(s['data'] for s in sections.values() if s['index'] == sym['link'])
    for at in range(0, sym['size'], 24):
        n, info, other, section, value, size = struct.unpack_from('<IBBHQQ', sym['data'], at)
        name = string(strings, n)
        if name:
            need(name not in symbols, 'duplicate symbol')
            symbols[name] = {'name': name, 'info': info, 'other': other, 'section': section, 'value': value, 'size': size}
    ph = []
    if h[10]:
        need(h[9] == 56 and h[5] + h[9] * h[10] <= len(raw), 'program headers')
        ph = [struct.unpack_from('<IIQQQQQQ', raw, h[5] + i * h[9]) for i in range(h[10])]
    return h, sections, symbols, ph


def main():
    need(not OUTPUT.exists(), 'fresh output')
    ledger = {}

    def read(path, expected=None):
        path = Path(path)
        need(path.is_file() and not path.is_symlink(), 'regular input: ' + str(path))
        raw = path.read_bytes()
        got = identity(raw)
        if expected is not None:
            need(got == expected if isinstance(expected, dict) else got['sha256'] == expected, 'identity: ' + str(path))
        ledger[str(path)] = got
        return raw

    self_raw = read(Path(__file__))
    adapter_raw = read(ADAPTER, ADAPTER_SHA)
    report_raw = read(BASE / 'report.json', REPORT_SHA)
    report = json.loads(report_raw)
    need(report['status'] == 'PASS' and report['schema'] == 'heptakernel.task-owner-start-original-objects.v1', 'actual report')
    for path, expected in report['original_inputs'].items():
        read(path, expected)
    need(len(report['original_inputs']) == 58, 'source/tool/provider input count')
    artifacts = {}
    for name, expected in report['artifacts'].items():
        need(name and not Path(name).is_absolute() and '..' not in Path(name).parts, 'artifact path')
        artifacts[name] = read(BASE / name, expected)
        wanted_mode = 0o500 if name == 'inputs/invoked-original-compiler' else 0o600
        need((BASE / name).stat().st_mode & 0o777 == wanted_mode, 'artifact mode: ' + name)
    need(len(artifacts) == 68 and {p.relative_to(BASE).as_posix() for p in BASE.rglob('*') if p.is_file()}
         == set(artifacts) | {'report.json'}, 'complete saved output inventory')
    need(artifacts['inputs/adapter.py'] == adapter_raw, 'invoked adapter source snapshot')
    helper_raw = read(HELPER, HELPER_SHA)
    helper_ast = ast.parse(helper_raw)
    selected_names = {'require', 'identity', 'decode_object'}
    picked = [n for n in helper_ast.body if isinstance(n, ast.FunctionDef) and n.name in selected_names]
    need({n.name for n in picked} == selected_names, 'independent parser AST closure')
    module = ast.Module(body=picked, type_ignores=[])
    selected_ast = ast.dump(module, include_attributes=False).encode()
    scope = {'struct': struct, 're': re, 'hashlib': hashlib,
             'PROFILES': {'.hia.abi': (b'HIALVW01', 1), '.hia.vabi': (b'HIAVMW01', 3),
                          '.hia.uabi': (b'HIAUVW01', 4), '.hia.aabi': (b'HIAACW01', 5)}}
    exec(compile(module, '<verified-independent-ELF-parser-only>', 'exec'), scope)
    decode = scope['decode_object']
    source = artifacts['inputs/source.hepta']
    need(identity(source) == report['source'], 'source stdin identity')
    need(re.findall(rb'\{"function":"(\w+)"\}', source) == [b'native_disk_init_task_owner_preflight',
         b'native_disk_init_context_start', b'native_disk_init_task_owner_publish'], 'three original source calls')
    need(b'  okay:bool = compare.eq(status64,zero64)\n' in source
         and b'block provider_refused(diagnostic:u64)\n  ret(diagnostic)\n' in source, 'full-u64 provider-status boundary')
    commands = report['commands']
    need(len(commands) == 3, 'three tool receipts')
    for i, label in enumerate(('compile-1', 'compile-2', 'link')):
        row = commands[i]
        need(row['cwd'] == str(BASE) and row['environment'] == {'LC_ALL': 'C', 'PATH': ''}
             and row['started'] is True and row['exit_code'] == 0 and row['timeout_seconds'] == 120, 'actual command boundary')
        for stream in ('stdout', 'stderr'):
            need(identity(artifacts[label + '.' + stream]) == row[stream], 'complete command stream')
        need(artifacts[label + '.stderr'] == b'', 'zero tool stderr')
    compiler_path = str(BASE / 'inputs/invoked-original-compiler')
    need(commands[0]['argv'] == commands[1]['argv'] == [compiler_path]
         and commands[0]['stdin'] == commands[1]['stdin'] == identity(source), 'two exact original compiler invocations')
    need(artifacts['compile-1.stdout'] == artifacts['compile-2.stdout'] == artifacts['objects/start.o'], 'two original objects byte-identical')
    need(identity(artifacts['objects/start.o']) == report['original_start_object'], 'start original object')
    labels = ['start', 'owner', 'context', 'user_context']
    argv = ['/usr/bin/x86_64-linux-gnu-ld.bfd', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack', '-e', '0',
            '-o', str(BASE / 'analysis.elf')] + [str(BASE / 'objects' / (label + '.o')) for label in labels]
    need(commands[2]['argv'] == argv and commands[2]['stdin'] is None and artifacts['link.stdout'] == b'', 'one fixed original ld command')
    need(report['actual_original_compiler_calls'] == 2 and report['actual_static_linker_calls'] == 1, 'actual tool counts')

    objects, original_texts, metadata_bytes = {}, {}, []
    need([row['label'] for row in report['objects']] == labels, 'ordered four objects')
    for row in report['objects']:
        raw = artifacts['objects/' + row['label'] + '.o']
        obj, text = decode(raw)
        need(obj == {k: row[k] for k in obj}, 'full original object/metadata observation: ' + row['label'])
        need(raw == Path(row['original_path']).read_bytes(), 'provider original bytes')
        objects[row['label']], original_texts[row['label']] = obj, text
        _, sections, _, _ = elf_tables(raw)
        metadata_bytes.append(sections['.hia.abi']['data'])
    start = objects['start']
    need(start['metadata']['exports'] == {'native_disk_init_task_owner_start': {
         'parameters': [6, 7, 7], 'result': 1, 'effects': 14, 'calls': 0, 'contract': 1, 'symbol': 2}}, 'fixed start export ABI')
    expected_imports = {'native_disk_init_task_owner_preflight': ([6, 6, 6], 3, 10),
                        'native_disk_init_context_start': ([6, 7], 1, 14),
                        'native_disk_init_task_owner_publish': ([6, 6, 7], 3, 14)}
    need(set(start['metadata']['imports']) == set(expected_imports), 'fixed three imports')
    for name, (params, result, effects) in expected_imports.items():
        row = start['metadata']['imports'][name]
        need((row['parameters'], row['result'], row['effects'], row['calls'], row['contract']) == (params, result, effects, 1, 1), 'exact start import')
    canonical = report['canonical_object']
    need(canonical['text'] == start['text'] and canonical['metadata'] == identity(metadata_bytes[0])
         and canonical['complete_canonical_layout_checked'] is True and canonical['complete_metadata_checked'] is True
         and canonical['export_spans'] == [{'name': 'native_disk_init_task_owner_start', 'offset': 1066, 'bytes': 99}], 'canonical start receipt')
    providers = {}
    for label, obj in objects.items():
        for name in obj['exports']:
            need(name not in providers, 'duplicate export')
            providers[name] = label
    bindings = []
    for label in labels:
        for name, declaration in objects[label]['metadata']['imports'].items():
            need(name in providers, 'undefined import')
            exported = objects[providers[name]]['metadata']['exports'][name]
            need(all(declaration[k] == exported[k] for k in ('parameters', 'result', 'effects', 'contract')), 'exact ordinary provider signature')
            bindings.append({'caller': label, 'name': name, 'provider': providers[name], 'signature': declaration})
    key = lambda row: (row['caller'], row['name'])
    need(len(providers) == 6 and len(bindings) == 4 and sorted(bindings, key=key) == sorted(report['import_bindings'], key=key), 'four-object complete graph')
    image_raw = artifacts['analysis.elf']
    need(identity(image_raw) == report['analysis_image'], 'linked image identity')
    h, sections, symbols, ph = elf_tables(image_raw)
    need(h[1] == 3 and h[4] == 0, 'ET_DYN analysis image with zero entry')
    need(not any(s['section'] == 0 for s in symbols.values())
         and not any(s['type'] in (4, 9) and s['size'] for s in sections.values()), 'no unresolved symbols or dynamic relocations')
    stack_segments = [row for row in ph if row[0] == 0x6474e551]
    need(len(stack_segments) == 1 and stack_segments[0][1] == 6
         and not any(row[0] == 3 for row in ph), 'NX GNU stack and no interpreter')
    need(sections['.hia.abi']['data'] == b''.join(metadata_bytes), 'all four metadata byte strings retained in original order')
    text = sections['.text']
    spans, rewrites = [], []
    for label in labels:
        obj = objects[label]
        bases = {symbols[name]['value'] - exp['value'] for name, exp in obj['exports'].items()}
        need(len(bases) == 1, 'same relative export base')
        base = bases.pop()
        before = original_texts[label]
        wanted = bytearray(before)
        for relocation in obj['metadata']['relocations']:
            at = relocation['offset']
            target = symbols[relocation['name']]['value']
            displacement = target - (base + at + 4)
            need(-(1 << 31) <= displacement < (1 << 31), 'signed rel32 displacement')
            wanted[at:at + 4] = struct.pack('<i', displacement)
            need(before[at - 1] == 0xe8 and before[at:at + 4] == b'\0' * 4, 'unmodified source CALL')
            rewrites.append({'caller': label, 'name': relocation['name'], 'operand_address': base + at,
                             'target': target, 'after_hex': wanted[at:at + 4].hex()})
        offset = base - text['address']
        need(0 <= offset <= text['size'] - len(wanted) and text['data'][offset:offset + len(wanted)] == wanted, 'entire linked original text')
        for name, exp in obj['exports'].items():
            symbol = symbols[name]
            need(symbol['size'] == exp['size'] and symbol['info'] == exp['info'] and symbol['other'] == 0
                 and symbol['section'] == text['index'], 'linked export definition')
        spans.append({'label': label, 'base': base, 'end': base + len(wanted), 'linked_text': identity(bytes(wanted))})
    need(spans == report['bound_object_texts'] and rewrites == report['exact_CALL_relocations'] and len(rewrites) == 4, 'all original text/call receipts')
    need(all(a['end'] <= b['base'] for a, b in zip(spans, spans[1:])), 'disjoint ordered object text spans')
    padding = []
    for left, right in zip(spans, spans[1:]):
        low, high = left['end'] - text['address'], right['base'] - text['address']
        padding.append({'base': left['end'], 'end': right['base'], 'bytes_hex': text['data'][low:high].hex()})
    need(spans[0]['base'] == text['address'] and spans[-1]['end'] == text['address'] + text['size'], 'whole linked text partition')
    readback = json.loads(artifacts['inputs/disjoint-readback.json'])
    need(len(readback['members']) == 47, '47 original compiler files')
    for name, expected in readback['members'].items():
        need(identity(artifacts['inputs/toolchain/' + name]) == expected, 'saved original compiler snapshot')
    compiler_sha = 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        need(identity(artifacts['inputs/toolchain/' + name])['sha256'] == compiler_sha
             and len(artifacts['inputs/toolchain/' + name]) == 853923, 'four original compiler binaries')
    need(artifacts['inputs/invoked-original-compiler'] == artifacts['inputs/toolchain/compiler-rebuilt-2'], 'actual invoked original compiler bytes')
    need(artifacts['inputs/linker'] == Path(commands[2]['argv'][0]).read_bytes(), 'actual linker current bytes')
    original_release = json.loads(artifacts['inputs/toolchain/report.json'])
    lock = json.loads(artifacts['inputs/toolchain/inputs/compatibility/hia-link-disjoint-toolchain-lock.json'])
    need(original_release['status'] == 'PASS' and original_release['native_successor_rebuilds'] == 3
         and original_release['all_four_native_executables_byte_identical'] is True
         and original_release['source_and_producer_reread_unchanged'] is True, 'fixed original release receipt')
    need(lock['compiler_sha256'] == compiler_sha and lock['compiler_bytes'] == 853923
         and lock['profile'] == 'hepta.hia.program.disjoint.v1' and lock['metadata_contract'] == 1, 'original unchanged disjoint lock')
    for name, digest in original_release['source_inputs'].items():
        need(identity(artifacts['inputs/toolchain/inputs/' + name])['sha256'] == digest, 'source closure in original release')
    for name, keyname in [('candidate-seed.hepta', 'seed_source_sha256'), ('candidate-self.hepta', 'compiler_source_sha256')]:
        need(identity(artifacts['inputs/toolchain/candidate/' + name])['sha256'] == lock[keyname], 'original compiler source lock')
    need(all(report[k] == 0 for k in ('subject_entries', 'provider_entries', 'native_library_loads', 'native_prelink_entries', 'guest_executions')), 'no subject or provider entry')
    need(all(report[k] is False for k in ('runtime_activation', 'actual_owner_storage_bound', 'actual_callsite_integrated',
                                         'current_task_authority_established', 'full_integrated_stack_proved'))
         and report['full_linux_acceptance'] == 'HOLD', 'qualification scope')
    for path, expected in ledger.items():
        need(identity(Path(path).read_bytes()) == expected, 'final input reread: ' + path)
    result = {'schema': 'heptakernel.task-owner-start-objects-independent-review.v1', 'status': 'PASS',
              'adapter': identity(adapter_raw), 'original_report': identity(report_raw), 'reviewer_script': identity(self_raw),
              'independent_object_parser': {'source': identity(helper_raw), 'selected_definitions': sorted(selected_names),
                                           'selected_AST_sha256': hashlib.sha256(selected_ast).hexdigest(),
                                           'same_verified_bytes_parsed': True, 'whole_helper_imported_or_run': False},
              'complete_adapter_source_read': True,
              'adapter_review': {
                  'fixed_source_ABI_proof_and_original_disjoint_lock': True,
                  'original_release_47_files_and_four_identical_compilers': True,
                  'only_original_pure_ELF_metadata_canonical_observer_definitions_loaded': True,
                  'exact_two_compiler_and_one_linker_commands': True,
                  'positive_results_source_and_object_bound': True,
                  'nonzero_exit_stderr_mismatched_bytes_unresolved_imports_and_changed_inputs_refuse': True,
                  'post_start_exception_preserves_raw_outputs_and_writes_FAILED': True,
                  'setup_refusal_before_output_creation_has_no_tool_execution_receipt': True,
                  'timeout_keeps_raw_stream_files_but_per_stream_hashes_may_not_be_recorded_in_failed_command': True},
              'source': identity(source), 'original_start_object': report['original_start_object'],
              'actual_saved_tool_run': {'original_compiler_calls': 2, 'static_linker_calls': 1,
                                        'commands': commands, 'repeated_by_this_reviewer': False},
              'objects': 4, 'unique_exports': 6, 'import_records': 4, 'external_CALL_relocations': 4,
              'independent_bindings': bindings, 'exact_CALL_relocations': rewrites, 'bound_object_texts': spans,
              'all_original_metadata_bytes_retained': True, 'linker_padding_only': padding,
              'analysis_image': identity(image_raw), 'entry_point': 0, 'PT_GNU_STACK_flags': 6,
              'artifacts_verified': 68, 'whole_output_directory_files': 69, 'original_inputs_verified': 58,
              'all_review_inputs': ledger, 'all_review_input_count': len(ledger), 'all_inputs_reread': True,
              'findings': [], 'blocking_findings': [],
              'scope': 'Read-only independent observation of existing original compilation and static four-object binding.',
              'limitations': ['No source or machine entry, provider, library, prelink gate or guest was executed by this reviewer.',
                              'Static linking and full text/metadata identity do not establish root validity, actual owner storage, stable exclusive guard or MM authority.',
                              'No callback hook, boot callsite, full caller stack or privileged return path is integrated or qualified.',
                              'Original compiler process receipts are preserved root observations, not replayed by this reviewer.',
                              'No general machine semantics proof follows from this object and relocation review.'],
              'compiler_calls_by_reviewer': 0, 'linker_calls_by_reviewer': 0, 'adapter_runs_by_reviewer': 0,
              'subject_entries': 0, 'provider_entries': 0, 'native_prelink_entries': 0, 'native_library_loads': 0,
              'guest_executions': 0, 'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}
    raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    with OUTPUT.open('xb') as stream:
        stream.write(raw)
    OUTPUT.chmod(0o600)
    if OUTPUT.read_bytes() != raw:
        OUTPUT.unlink()
        raise ValueError('review output reread failed')
    print(json.dumps({'status': 'PASS', 'review': str(OUTPUT), 'identity': identity(raw),
                      'objects': 4, 'exports': 6, 'CALL_relocations': 4, 'subject_entries': 0}))


if __name__ == '__main__':
    main()
