#!/usr/bin/env python3
"""Independent data-only readback of a completed link; never execute its code."""
from pathlib import Path
import hashlib
import json
import re
import stat
import struct

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
RUN = ROOT / 'brk-data-analysis-01'
OUT = ROOT / 'brk-data-analysis-seal'
PROFILE = {'.hia.abi': (b'HIALVW01', 1), '.hia.vabi': (b'HIAVMW01', 3),
           '.hia.uabi': (b'HIAUVW01', 4), '.hia.aabi': (b'HIAACW01', 5)}
INPUTS = {}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())

def cstring(raw, at):
    require(0 <= at < len(raw), 'string offset')
    end = raw.find(b'\0', at)
    require(end >= at, 'terminated string')
    return raw[at:end].decode('ascii')

def raw_object(raw):
    # Independent data parsing; no original elf/metadata function is invoked.
    require(len(raw) >= 64, 'ELF header extent')
    h = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    require(h[0] == b'\x7fELF\x02\x01\x01' + bytes(9) and h[1:4] == (1, 62, 1), 'original relocatable x86-64 ELF')
    require(h[4:6] == (0, 0) and h[7:12] == (0, 64, 0, 0, 64) and h[12] in (6, 8)
            and h[6] + 64 * h[12] == len(raw), 'closed original ELF shape')
    section_rows = [struct.unpack_from('<IIQQQQIIQQ', raw, h[6] + i * 64) for i in range(h[12])]
    shstr = section_rows[h[13]]
    names = raw[shstr[4]:shstr[4] + shstr[5]]
    sections = {}
    for i, row in enumerate(section_rows):
        name = cstring(names, row[0])
        require(name not in sections and row[4] <= len(raw) and row[5] <= len(raw) - row[4], 'section name/range')
        sections[name] = dict(index=i, type=row[1], flags=row[2], offset=row[4], size=row[5],
                              link=row[6], info=row[7], stride=row[9], data=raw[row[4]:row[4] + row[5]])
    text = sections['.text']
    require(text['index'] == 1 and text['flags'] == 6, 'original text section')
    symtab = sections['.symtab']
    strings_row = section_rows[symtab['link']]
    strings = raw[strings_row[4]:strings_row[4] + strings_row[5]]
    require(symtab['size'] % 24 == 0, 'whole symbol table')
    records, symbols = [], {}
    for at in range(0, symtab['size'], 24):
        name, info, other, section, value, size = struct.unpack_from('<IBBHQQ', symtab['data'], at)
        name = cstring(strings, name)
        row = dict(name=name, info=info, other=other, section=section, value=value, size=size)
        records.append(row)
        if name:
            require(name not in symbols, 'unique nonempty original symbol')
            symbols[name] = row
    relocations = []
    for name, section in sections.items():
        if section['type'] not in (4, 9):
            continue
        require(name == '.rela.text' and section['type'] == 4 and section['stride'] == 24
                and section['info'] == 1 and section['link'] == symtab['index'] and section['size'] % 24 == 0, 'original relocation section')
        for at in range(0, section['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', section['data'], at)
            index, kind = info >> 32, info & 0xffffffff
            require(kind == 4 and addend == -4 and 0 < index < len(records), 'PLT32 relocation identity')
            symbol = records[index]
            require((symbol['section'], symbol['info'], symbol['value'], symbol['size']) == (0, 18, 0, 0), 'external function relocation')
            require(1 <= offset <= len(text['data']) - 4 and text['data'][offset - 1] == 0xe8
                    and text['data'][offset:offset + 4] == bytes(4), 'complete direct CALL operand')
            relocations.append(dict(offset=offset, name=symbol['name'], addend=addend))
    require(len({r['offset'] for r in relocations}) == len(relocations), 'unique relocation operands')
    exports = {name: row for name, row in symbols.items() if row['section'] and row['info'] >> 4 == 1}
    require(exports and all((s['section'], s['info']) == (1, 18) for s in exports.values()), 'global original text definitions')
    mnames = [n for n in sections if n.startswith('.hia.')]
    require(len(mnames) <= 1 and all(n in PROFILE for n in mnames), 'known single metadata section')
    imeta, emeta = {}, {}
    if mnames:
        mname = mnames[0]
        data = sections[mname]['data']
        magic, tag = PROFILE[mname]
        require(len(data) >= 32 and data[:8] == magic, 'metadata magic')
        version, count, stride = struct.unpack_from('<3Q', data, 8)
        require(version == 1 and stride == 320 and len(data) == 32 + count * 320, 'complete metadata extent')
        for i in range(count):
            at = 32 + i * 320
            kind, length, arity, result, effects = struct.unpack_from('<5Q', data, at)
            params = list(struct.unpack_from('<16Q', data, at + 40))
            index, calls, contract = struct.unpack_from('<3Q', data, at + 296)
            require(kind in (1, 2) and 0 < length <= 127 and arity <= 16 and contract == tag, 'metadata record header')
            require(params[arity:] == [0] * (16 - arity) and set(params[:arity]) <= {1, 6, 7}
                    and result in (1, 3) and effects in (10, 14, 30)
                    and sum(2 if x in (6, 7) else 1 for x in params[:arity]) <= 6, 'register type/effects')
            name = data[at + 168:at + 168 + length].decode('ascii')
            require(re.fullmatch('[A-Za-z_][A-Za-z_0-9]*', name)
                    and data[at + 168 + length:at + 296] == bytes(128 - length), 'metadata name/padding')
            require(2 <= index < len(records) and name not in imeta and name not in emeta, 'metadata symbol/index')
            symbol = records[index]
            require(symbol['name'] == name and symbol['info'] == 18 and symbol['other'] == 0, 'metadata exact symbol')
            if kind == 1:
                require((symbol['section'], symbol['value'], symbol['size']) == (0, 0, 0)
                        and calls == sum(r['name'] == name for r in relocations), 'import record count')
                target = imeta
            else:
                require(symbol['section'] == 1 and calls == 0 and 0 < symbol['size'] <= len(text['data']) - symbol['value'], 'export extent')
                target = emeta
            target[name] = dict(parameters=params[:arity], result=result, effects=effects, calls=calls, contract=contract, symbol=index)
        require(set(imeta) == {n for n, r in symbols.items() if not r['section']} and set(emeta) == set(exports), 'all metadata symbols bound')
    else:
        require(not relocations and not any(not r['section'] for r in symbols.values()), 'no untyped import')
    return dict(identity=identity(raw), text=identity(text['data']), exports=exports,
                metadata=dict(section=mnames[0] if mnames else None, imports=imeta, exports=emeta, relocations=relocations))


def read(path):
    p = Path(path)
    require(p.is_file() and not p.is_symlink(), 'ordinary file: ' + str(p))
    raw = p.read_bytes()
    ident = identity(raw)
    if str(p) in INPUTS:
        require(INPUTS[str(p)] == ident, 'stable file: ' + str(p))
    INPUTS[str(p)] = ident
    return raw


def linked_elf(raw):
    h = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    require(h[0] == b'\x7fELF\x02\x01\x01' + bytes(9) and h[1:5] == (3, 62, 1, 0), 'ET_DYN/x86-64/entry zero')
    require(h[7] == 0 and h[8] == 64 and h[9] == 56 and h[11] == 64, 'canonical ELF header')
    require(h[5] + 56 * h[10] <= len(raw) and h[6] + 64 * h[12] == len(raw), 'complete header tables')
    ph = [struct.unpack_from('<IIQQQQQQ', raw, h[5] + i * 56) for i in range(h[10])]
    for row in ph:
        require(row[2] <= len(raw) and row[5] <= len(raw) - row[2] and row[6] >= row[5], 'program file/memory extent')
    stacks = [r for r in ph if r[0] == 0x6474e551]
    require(len(stacks) == 1 and stacks[0][1] & 1 == 0, 'NX GNU stack')
    require(not any(r[0] == 3 for r in ph), 'no interpreter program header')
    require(not any(r[0] == 1 and r[1] & 3 == 3 for r in ph), 'no writable executable load segment')
    rows = [struct.unpack_from('<IIQQQQIIQQ', raw, h[6] + i * 64) for i in range(h[12])]
    string_row = rows[h[13]]
    strings = raw[string_row[4]:string_row[4] + string_row[5]]
    sections = {}
    for i, r in enumerate(rows):
        name = cstring(strings, r[0])
        require(name not in sections, 'unique linked section names')
        if r[1] != 8:
            require(r[4] <= len(raw) and r[5] <= len(raw) - r[4], 'complete linked section extent')
        sections[name] = dict(index=i, type=r[1], flags=r[2], address=r[3], offset=r[4], size=r[5], link=r[6],
                              info=r[7], alignment=r[8], stride=r[9], data=b'' if r[1] == 8 else raw[r[4]:r[4] + r[5]])
    tables = {}
    for tname in ('.symtab', '.dynsym'):
        table = sections[tname]
        require(table['stride'] == 24 and table['size'] % 24 == 0, 'whole linked symbol table')
        srow = rows[table['link']]
        names = raw[srow[4]:srow[4] + srow[5]]
        symbols = {}
        for at in range(0, table['size'], 24):
            offset, info, other, section, value, size = struct.unpack_from('<IBBHQQ', table['data'], at)
            name = cstring(names, offset)
            if not name:
                continue
            require(name not in symbols and section != 0, 'no duplicate/undefined named linked symbol')
            symbols[name] = dict(name=name, info=info, other=other, section=section, value=value, size=size)
        tables[tname] = symbols
    require(not any(s['type'] in (4, 9) and s['size'] for s in sections.values()), 'no remaining relocation section')
    require([n for n, s in sections.items() if s['flags'] & 4] == ['.text'], 'only original text is executable section')
    dynamic = sections['.dynamic']['data']
    require(len(dynamic) % 16 == 0, 'whole dynamic entries')
    tags = [struct.unpack_from('<QQ', dynamic, at) for at in range(0, len(dynamic), 16)]
    forbidden = {1, 12, 13, 25, 26, 32}
    require(not any(t in forbidden for t, _ in tags), 'no needed library or init/fini/preinit hooks')
    return sections, tables, ph, tags


def main():
    require(not (OUT / 'independent-review.json').exists(), 'fresh evidence review receipt')
    own = read(Path(__file__))
    report_raw = read(RUN / 'report.json')
    require(identity(report_raw)['git_blob'] == '5b97090b9414ad6a9d82cdceabfa10a0532afb3b', 'exact original report')
    report = json.loads(report_raw)
    require(report['status'] == 'PASS' and report['schema'] == 'heptakernel.brk-data-analysis-graph.v1', 'original status/schema')
    require((report['candidate_object_count'], report['retained_prior_objects'], report['unique_exports'],
             report['import_record_count'], report['actual_external_CALL_relocations'], report['actual_static_linker_calls']) == (94, 92, 104, 93, 130, 1), 'original counts')
    require(report['all_inputs_reread'] and report['all_snapshots_final_whole_byte_reread'], 'original final readback gates')
    for field in ('compiler_calls', 'subject_entries', 'provider_entries', 'native_prelink_entries', 'native_libraries_loaded', 'guest_executions'):
        require(report[field] == 0, 'original execution scope: ' + field)
    for field in ('assembly_object_included', 'whole_assembly_callsite_binding', 'current_task_authority_qualified',
                  'physical_transactions_qualified', 'full_integrated_stack_proved', 'runtime_activation', 'original_profile_gates_changed'):
        require(report[field] is False, 'original claim boundary: ' + field)
    require(report['full_linux_acceptance'] == 'HOLD', 'full Linux remains HOLD')
    present = {p.relative_to(RUN).as_posix() for p in RUN.rglob('*') if p.is_file()}
    require(present == set(report['artifacts']) | {'report.json'} and len(present) == 105, 'complete original 105-file directory')
    for rel, ident in report['artifacts'].items():
        p = RUN / rel
        raw = read(p)
        require({**identity(raw), 'mode': stat.S_IMODE(p.stat().st_mode)} == ident and ident['mode'] == 0o600, 'original complete artifact/mode: ' + rel)
    for p, ident in report['original_inputs'].items():
        require(identity(read(Path(p))) == ident, 'full original input: ' + p)
    require(len(report['original_inputs']) == 101 and len(report['original_snapshots']) == 7, 'original closure sizes')
    for p, ident in report['original_snapshots'].items():
        require(identity(read(Path(p))) == ident, 'full original saved snapshot: ' + p)
    source_review = ROOT / 'independent-brk-data-analysis-review'
    history_inventory = {}
    for name in ('review.json', 'review_brk_data_analysis.py', 'read-review.stdout', 'read-review.stderr', 'manifest.json', 'ready-tree.json'):
        history_inventory[name] = identity(read(source_review / name))
    require(history_inventory['review.json']['git_blob'] == '42c7b0659177f7568a2df4b99c593921b3dcd389'
            and history_inventory['manifest.json']['git_blob'] == '1f659cfaef33a9002c6efa371cc7a86fd863414b', 'exact prior independent source review')
    graph_raw = read(RUN / 'inputs/base-graph-report.json')
    compile_raw = read(RUN / 'inputs/original-compile-report.json')
    require(identity(graph_raw) == report['graph_parent'] and identity(compile_raw) == report['compiler_receipt'], 'parent report attribution')
    graph, compiled = json.loads(graph_raw), json.loads(compile_raw)
    old = {r['label']: r for r in graph['candidate_objects']}
    require(len(old) == 93 and report['terminal_byte_bindings'] == graph['terminal_byte_bindings'], 'unaltered parent terminal provenance')
    entries = report['candidate_objects']
    labels = [r['label'] for r in entries]
    expected_labels = [r['label'] for r in graph['candidate_objects'] if r['label'] != 'shared-vm-frame'] + ['brk-data-vm-frame', 'brk-data-admission']
    require(labels == expected_labels and len(labels) == len(set(labels)) == 94, 'exact ordered 92+2 graph')
    object_data, object_sections, object_parsed = {}, {}, {}
    for row in entries:
        raw = read(RUN / 'objects' / (row['label'] + '.o'))
        parsed = raw_object(raw)
        require(all(parsed[k] == row[k] for k in ('identity', 'text', 'exports', 'metadata')), 'independent complete object parse: ' + row['label'])
        if row['label'] in old:
            require(all(parsed[k] == old[row['label']][k] for k in ('identity', 'text', 'exports', 'metadata')), 'retained original93 object')
        else:
            profile = 'vm' if row['label'] == 'brk-data-vm-frame' else 'ordinary'
            require(parsed['identity'] == compiled['profiles'][profile]['object'], 'new original compiler output')
        object_data[row['label']] = raw
        object_parsed[row['label']] = parsed
        # Only the data slices needed for independent linked-byte recomputation.
        shoff = struct.unpack_from('<Q', raw, 40)[0]
        n, shstr = struct.unpack_from('<HH', raw, 60)
        rows = [struct.unpack_from('<IIQQQQIIQQ', raw, shoff + i * 64) for i in range(n)]
        ns = rows[shstr]; strings = raw[ns[4]:ns[4] + ns[5]]
        object_sections[row['label']] = {cstring(strings, x[0]): raw[x[4]:x[4] + x[5]] for x in rows}
    require(len(report['retired_objects']) == 1, 'one retained retirement record')
    retired = raw_object(read(RUN / 'inputs/retired-vm-object.o'))
    require(all(retired[k] == old['shared-vm-frame'][k] == report['retired_objects'][0][k] for k in retired), 'original retired VM bytes retained')
    providers = {name: row for row in entries for name in row['exports']}
    require(len(providers) == 104 and sum(len(row['exports']) for row in entries) == 104, 'unique 104 definitions')
    expected_imports = []
    terminals = {'native_disk_init_anon_publish': ([6, 7, 6], 1, 30),
                 'native_disk_init_anon_zero': ([6, 6, 6], 1, 30), 'native_disk_init_usercopy': ([6, 6, 7], 1, 30)}
    for row in entries:
        for name, imported in object_parsed[row['label']]['metadata']['imports'].items():
            provider = providers[name]
            signature = (imported['parameters'], imported['result'], imported['effects'])
            if name in terminals:
                provenance = graph['terminal_byte_bindings'][name]
                require(signature == terminals[name] and provider['identity'] == provenance['identity']
                        and provider['text'] == provenance['text'] and provider['exports'][name]['value'] == provenance['entry_offset'], 'unaltered original terminal binding')
                binding = 'fixed-original-terminal-bytes'
            else:
                exported = provider['metadata']['exports'][name]
                require(signature == (exported['parameters'], exported['result'], exported['effects']), 'typed cross-component signature')
                binding = 'exact-typed-metadata'
            rels = [r for r in row['metadata']['relocations'] if r['name'] == name]
            require(len(rels) == imported['calls'], 'exact import CALL count')
            expected_imports.append(dict(caller=row['label'], name=name, provider=provider['label'], signature=imported, binding=binding, CALL_relocations=rels))
    require(expected_imports == report['import_bindings'] and len(expected_imports) == 93, 'all 93 report import bindings recomputed')
    image_raw = read(RUN / 'analysis.elf')
    require(identity(image_raw) == report['image'] and identity(image_raw)['git_blob'] == 'c332645e7c3add748f8510090d72674df982d8e2', 'exact complete linked image')
    sections, symbol_tables, ph, dynamic = linked_elf(image_raw)
    text = sections['.text']; symbols = symbol_tables['.symtab']
    for table in symbol_tables.values():
        require({n for n, s in table.items() if s['info'] == 18} == set(providers), 'both linked symbol tables bind all 104 functions')
        require(not any(s['info'] >> 4 == 2 for s in table.values()), 'no weak named symbols')
    spans, call_bindings = [], []
    metadata = {name: b'' for name in PROFILE}
    patched_bytes = 0
    for row in entries:
        label = row['label']; original_sections = object_sections[label]
        bases = {symbols[n]['value'] - s['value'] for n, s in row['exports'].items()}
        require(len(bases) == 1, 'same linked base from every component export')
        base = bases.pop(); before = original_sections['.text']; expected = bytearray(before)
        for r in row['metadata']['relocations']:
            offset, name = r['offset'], r['name']; target = symbols[name]['value']
            delta = target - (base + offset + 4)
            require(-(1 << 31) <= delta < (1 << 31), 'signed32 CALL target range')
            expected[offset:offset + 4] = delta.to_bytes(4, 'little', signed=True)
            at = base + offset - text['address']
            require(text['data'][at - 1] == 0xe8 and int.from_bytes(text['data'][at:at + 4], 'little', signed=True) + base + offset + 4 == target, 'actual linked E8 target independently decoded')
            call_bindings.append(dict(caller=label, name=name, operand_address=base + offset, target=target,
                                      before_hex=before[offset:offset + 4].hex(), after_hex=bytes(expected[offset:offset + 4]).hex()))
            patched_bytes += 4
        at = base - text['address']
        require(at >= 0 and text['data'][at:at + len(expected)] == bytes(expected), 'complete object text recomputation')
        for name, before_symbol in row['exports'].items():
            for table in symbol_tables.values():
                after = table[name]
                require(after['section'] == text['index'] and after['value'] == base + before_symbol['value']
                        and after['size'] == before_symbol['size'] and after['info'] == 18 and after['other'] == 0, 'both tables full linked export extent')
        spans.append(dict(label=label, base=base, end=base + len(expected), original_text=identity(before), linked_text=identity(bytes(expected))))
        for section_name in PROFILE:
            metadata[section_name] += original_sections.get(section_name, b'')
    spans.sort(key=lambda r: r['base'])
    require(spans == report['bound_object_texts'] and call_bindings == report['bound_CALL_relocations']
            and len(call_bindings) == 130 and patched_bytes == 520, 'all report whole-text and 130 CALL rows match')
    require(spans[0]['base'] == text['address'] and spans[-1]['end'] == text['address'] + text['size'], 'entire linked text covered')
    gaps = []
    for a, b in zip(spans, spans[1:]):
        require(0 <= b['base'] - a['end'] < 16, 'component text disjoint/aligned')
        if a['end'] != b['base']:
            gaps.append(dict(start=a['end'], end=b['base'], hex=text['data'][a['end'] - text['address']:b['base'] - text['address']].hex()))
    require(gaps == report['linker_alignment_gaps'] and identity(text['data']) == report['text']
            and text['address'] == report['text_virtual_address'], 'complete text and exact alignment bytes')
    expected_metadata = {}
    for name, raw in metadata.items():
        if raw:
            require(sections[name]['data'] == raw, 'whole original metadata section concatenation')
            expected_metadata[name] = identity(raw)
        else:
            require(name not in sections, 'no extra profile metadata')
    require(expected_metadata == report['bound_metadata_sections'], 'metadata identities')
    require(len(report['commands']) == 1, 'one recorded actual linker invocation')
    command = report['commands'][0]
    argv = ['/usr/bin/x86_64-linux-gnu-ld.bfd', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack', '-e', '0', '-o', str(RUN / 'analysis.elf')]
    argv += [str(RUN / 'objects' / (row['label'] + '.o')) for row in entries]
    require(command['argv'] == argv and command['cwd'] == str(RUN)
            and command['environment'] == {'PATH': '', 'LC_ALL': 'C'} and command['timeout_seconds'] == 60
            and command['started'] is True and command['exit_code'] == 0, 'exact original linker command receipt')
    for stream in ('stdout', 'stderr'):
        data = read(RUN / ('link.' + stream))
        require(identity(data) == command[stream] and data == b'', 'both original linker streams')
    require(identity(read(RUN / 'inputs/linker'))['sha256'] == 'd2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b', 'original linker snapshot')
    require(identity(read(RUN / 'inputs/adapter.py'))['git_blob'] == '5202d302fc067d7e3f920b97fa3d242ed3ca69b9', 'actual source snapshot')
    require({identity(read(RUN / rel))['sha256'] for rel in report['artifacts']} >= {ident['sha256'] for ident in report['original_inputs'].values()}, 'every input content retained by output artifacts')
    for path, ident in INPUTS.items():
        require(identity(Path(path).read_bytes()) == ident, 'complete final original byte reread')
    require({p.relative_to(RUN).as_posix() for p in RUN.rglob('*') if p.is_file()} == present, 'original directory set stable')
    result = dict(schema='heptakernel.brk-data-analysis-actual-independent-review.v1', status='PASS',
        original_report=identity(report_raw), image=identity(image_raw), text=identity(text['data']),
        counts=dict(original_input_files=101, original_artifacts=104, original_run_files=105,
                    original_snapshots=7, objects=94, preserved_original_objects=92, exports=104,
                    import_records=93, external_calls=130, patched_operand_bytes=520,
                    original_recorded_linker_calls=1, reviewer_linker_calls=0),
        source_review_history=history_inventory,
        exact_104_function_bindings_in_both_symtab_and_dynsym=True,
        all_94_original_text_spans_and_130_actual_E8_targets_recomputed=True,
        all_93_typed_or_original_terminal_import_bindings_recomputed=True,
        whole_original_metadata_concatenations=expected_metadata,
        original_92_objects_and_retired_VM_preserved=True,
        complete_input_artifact_snapshot_command_stream_image_readback=True,
        every_original_input_content_present_in_retained_artifacts=True,
        linker_gaps=dict(count=len(gaps), bytes=sum(r['end'] - r['start'] for r in gaps), instruction_semantics_qualified=False),
        linked_image_observations=dict(type='ET_DYN', entry=0, mode=0o600, GNU_stack_executable=False,
            interpreter_header=False, writable_executable_load_segment=False, remaining_relocations=False,
            named_undefined_symbols=False, weak_symbols=False, executable_sections=['.text'],
            dynamic_library_dependencies=False, initializer_or_finalizer_hooks=False,
            program_headers=[list(r) for r in ph], dynamic_entries=[list(r) for r in dynamic]),
        prior_unexecuted_draft=dict(git_identity='f88b55eb7c3dde812d36bee3c8fa977993cada92', raw_file_retained=False,
            not_reconstructed=True, provenance='Earlier live source review identified re closure and final snapshot readback gaps; only the known identity and findings remain in archived review42c7.'),
        outer_process_history=dict(original_stdout_or_stderr_files_retained=False,
            parent_reported_exit_code=0, no_reconstructed_raw_outer_receipt=True,
            original_linker_command_and_two_streams_retained=True),
        reviewer=dict(source=identity(own), imports_of_adapter_or_original_reader_modules=0, adapter_calls=0,
            compiler_calls=0, linker_calls=0, HIA_calls=0, native_prelink_calls=0,
            subject_calls=0, provider_calls=0, library_loads=0, guest_calls=0),
        input_inventory=INPUTS,
        limitations=[
            'This new analysis image was linked once by root with the fixed original linker; the independent review only read existing files and did not repeat that invocation.',
            'The complete report is retained as its original bytes, with no JavaScript parse/reserialize of u64 values.',
            'The 5202 source and its prior independent review are preserved; original f88 draft bytes and outer process stream files were not retained and are not invented.',
            'Known terminal provenance limitations from the original graph remain unchanged.',
            'No assembly argument/root binding, whole caller stack, live task/limit authority, physical provider operation, runtime activation, real syscall, architectural return, or full Linux acceptance is established.'],
        full_linux_acceptance='HOLD', refs_changed=False)
    raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    with (OUT / 'independent-review.json').open('xb') as f:
        f.write(raw)
    require((OUT / 'independent-review.json').read_bytes() == raw, 'review raw self-read')
    print(json.dumps(dict(status='PASS', report=identity(raw), inputs=len(INPUTS), objects=94,
                         CALLs=130, reviewer_linker_calls=0, subject_calls=0), sort_keys=True))


if __name__ == '__main__':
    main()
