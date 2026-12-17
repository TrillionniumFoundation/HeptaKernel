#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a fixed 98-object analysis graph and invoke the original linker once.

The completed original compiler outputs are inputs. No compiler, native
prelink, provider, subject, library loader, assembler or guest is invoked.
This is a static analysis image, with entry zero and no assembly caller.
"""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import re
import stat
import struct
import subprocess
import sys
import time

BASE_GRAPH_SHA = 'f1efe0450d0ff249ac4dfca9f58602a7a0938c73cfdcddbba8c654690895bf71'
BASE_GRAPH_REVIEW_SHA = 'bf7c30a12724f97cf3c7fc9ac5e883e6cc178e9374d64c92944573b648928154'
COMPILE_REPORT_SHA = 'de055254c58f597ad719fa50d5e3b91f5688935c144b62e686480e4556b793ad'
COMPILE_REVIEW_SHA = 'c84b2be9ef83a34fc2668c4e5a971fbdfc9afa46a8d1338e52ff829918eae8ca'
GRAPH_READER_SHA = '20154e4d7fae1145cba643c66841f4fd75204919fcec68c9d61288046893cb8f'
SCALAR_SHA = 'a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7'
LINKER_SHA = 'd2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b'
OBJECTS = {
    'disabled': ('linux-vm-stat-account-shadow-disabled', 'e34d64c8e895ff805659440eb635fa98bbddd233a145dd6fe0070b6becce657b', 'native_linux_vm_stat_account_shadow_disabled'),
    'enabled': ('linux-vm-stat-account-shadow-enabled', '8963d4b436b9943d8e44a79f7e040d3017f879c651f1d1223a33365552db5480', 'native_linux_vm_stat_account_shadow_enabled'),
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def read(path, digest=None):
    need(path.is_file() and not path.is_symlink(), 'nonregular file: ' + str(path))
    raw = path.read_bytes()
    if digest is not None:
        need(identity(raw)['sha256'] == digest, 'fixed identity: ' + str(path))
    return raw


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(read(path) == raw, 'saved bytes changed')


def serialize(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def pure_readers(graph_raw, scalar_raw):
    graph_tree, scalar_tree = ast.parse(graph_raw), ast.parse(scalar_raw)
    names = {'need', 'identity', 'metadata', 'object_record', 'signature'}
    constants = {'PROFILE', 'TERMINALS'}
    nodes, got_functions, got_constants = [], set(), set()
    for node in graph_tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            nodes.append(node)
            got_functions.add(node.name)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in constants:
                nodes.append(node)
                got_constants.add(node.targets[0].id)
    elf_nodes = [n for n in scalar_tree.body if isinstance(n, ast.FunctionDef) and n.name == 'elf']
    need(got_functions == names and got_constants == constants and len(elf_nodes) == 1,
         'exact unchanged pure reader definitions')
    namespace = {'hashlib': hashlib, 'struct': struct, 're': re}
    exec(compile(ast.Module(body=elf_nodes + nodes, type_ignores=[]), '<fixed-pure-ELF-graph-readers>', 'exec'), namespace)
    return namespace


def static_link(linker, output, objects, report):
    image = output / 'analysis.elf'
    argv = [str(linker), '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
            '-e', '0', '-o', str(image)] + [str(path) for _, path, _ in objects]
    row = {'argv': argv, 'cwd': str(output), 'environment': {'PATH': '', 'LC_ALL': 'C'},
           'timeout_seconds': 60, 'started': False}
    report['commands'].append(row)
    started = time.monotonic()
    with (output / 'link.stdout').open('xb') as out, (output / 'link.stderr').open('xb') as err:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                   env=row['environment'], cwd=output, close_fds=True)
        row['started'] = True
        try:
            process.wait(timeout=60)
        except BaseException:
            process.kill()
            process.wait()
            raise
        finally:
            row['exit_code'] = process.returncode
            row['seconds'] = round(time.monotonic() - started, 6)
    for stream in ('stdout', 'stderr'):
        path = output / ('link.' + stream)
        path.chmod(0o600)
        row[stream] = identity(read(path))
    need(row['exit_code'] == 0 and row['stderr']['bytes'] == 0, 'original static linker refused')
    image.chmod(0o600)
    return read(image)


def bind_image(raw, objects, readers):
    elf = readers['elf']
    image = elf(raw)
    need(struct.unpack_from('<HH', raw, 16) == (3, 62) and struct.unpack_from('<Q', raw, 24)[0] == 0,
         'analysis-only ET_DYN entry-zero image')
    phoff = struct.unpack_from('<Q', raw, 32)[0]
    phsize, phcount = struct.unpack_from('<HH', raw, 54)
    need(phsize == 56 and phoff + phsize * phcount <= len(raw), 'complete program header range')
    ph = [struct.unpack_from('<IIQQQQQQ', raw, phoff + i * phsize) for i in range(phcount)]
    stacks = [r for r in ph if r[0] == 0x6474e551]
    need(len(stacks) == 1 and stacks[0][1] & 1 == 0, 'nonexecutable GNU stack')
    need(not any(s['section'] == 0 for s in image['symbols'].values()), 'undefined linked symbol')
    need(not any(s['type'] in (4, 9) and s['size'] for s in image['sections'].values()),
         'remaining dynamic relocations')
    text = image['sections']['.text']
    definitions = {name: row['value'] for name, row in image['symbols'].items() if row['section'] != 0}
    expected_exports = {name for row, _, _ in objects for name in row['exports']}
    need({name for name, row in image['symbols'].items() if row['info'] == 18} == expected_exports,
         'complete linked global-function set')
    spans, calls = [], []
    metadata = {name: b'' for name in readers['PROFILE']}
    for row, _, original in objects:
        parsed = elf(original)
        for name in metadata:
            if name in parsed['sections']:
                metadata[name] += parsed['sections'][name]['data']
        bases = {definitions[name] - symbol['value'] for name, symbol in row['exports'].items()}
        need(len(bases) == 1, 'all public entry offsets agree')
        base = bases.pop()
        before = parsed['sections']['.text']['data']
        expected = bytearray(before)
        for relocation in row['metadata']['relocations']:
            offset, name = relocation['offset'], relocation['name']
            target = definitions[name]
            displacement = target + relocation['addend'] - (base + offset)
            need(-(1 << 31) <= displacement < 1 << 31, 'CALL displacement')
            expected[offset:offset + 4] = struct.pack('<i', displacement)
            calls.append({'caller': row['label'], 'name': name, 'operand_address': base + offset,
                          'target': target, 'before_hex': before[offset:offset + 4].hex(),
                          'after_hex': expected[offset:offset + 4].hex()})
        at = base - text['address']
        need(at >= 0 and bytes(expected) == text['data'][at:at + len(expected)],
             'whole object text differs beyond declared CALL operands')
        for name, symbol in row['exports'].items():
            current = image['symbols'][name]
            need(current['value'] == base + symbol['value'] and current['size'] == symbol['size'],
                 'complete linked export extent')
        spans.append({'label': row['label'], 'base': base, 'end': base + len(expected),
                      'original_text': identity(before), 'linked_text': identity(bytes(expected))})
    spans.sort(key=lambda r: r['base'])
    need(spans[0]['base'] == text['address'] and spans[-1]['end'] == text['address'] + text['size'],
         'complete linked text span')
    need(all(a['end'] <= b['base'] and b['base'] - a['end'] < 16 for a, b in zip(spans, spans[1:])),
         'nonoverlapping object text and alignment')
    gaps = [{'start': a['end'], 'end': b['base'],
             'hex': text['data'][a['end'] - text['address']:b['base'] - text['address']].hex()}
            for a, b in zip(spans, spans[1:]) if a['end'] != b['base']]
    need(len(calls) == 130, 'complete external CALL count')
    observed_metadata = {}
    for name, content in metadata.items():
        if content:
            need(name in image['sections'] and image['sections'][name]['data'] == content,
                 'whole metadata concatenation: ' + name)
            observed_metadata[name] = identity(content)
        else:
            need(name not in image['sections'], 'unexpected metadata section')
    return {'image': identity(raw), 'text': identity(text['data']), 'text_virtual_address': text['address'],
            'bound_object_texts': spans, 'bound_CALL_relocations': calls,
            'bound_metadata_sections': observed_metadata, 'linker_alignment_gaps': gaps,
            'linker_padding_instruction_semantics_checked': False, 'nonexecutable_GNU_stack': True,
            'whole_original_text_bound_except_declared_CALL_operands': True,
            'whole_metadata_concatenation_preserved': True}


def inventory(root):
    return {p.relative_to(root).as_posix(): {**identity(read(p)), 'mode': stat.S_IMODE(p.stat().st_mode)}
            for p in sorted(root.rglob('*')) if p.is_file() and p != root / 'report.json'}



def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace', type=Path, required=True)
    ap.add_argument('--accounting-compile-directory', type=Path, required=True)
    ap.add_argument('--accounting-review', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and __debug__ and not sys.flags.optimize, 'invoke Python -I -S -B')
    base = args.workspace.resolve()
    compiled = args.accounting_compile_directory.resolve()
    output = args.output.absolute()
    need(not output.exists(), 'new output directory required')
    output.mkdir(parents=True)
    inputs, snapshots = {}, {}
    report = {'schema': 'heptakernel.vm-account-analysis-graph.v1', 'status': 'STARTED', 'commands': [],
              'compiler_calls': 0, 'subject_entries': 0, 'provider_entries': 0,
              'native_prelink_entries': 0, 'native_libraries_loaded': 0, 'guest_executions': 0,
              'assembly_object_included': False, 'whole_assembly_callsite_binding': False,
              'current_task_authority_qualified': False, 'physical_transactions_qualified': False,
              'full_integrated_stack_proved': False, 'runtime_activation': False,
              'actual_runtime_shadow_stack_config_selected': False,
              'live_MM_counter_capture_or_publication_qualified': False,
              'accounting_profiles_alternative_not_joint_updates': True,
              'mapping_scalar_objects_included': False,
              'original_profile_gates_changed': False, 'full_linux_acceptance': 'HOLD'}
    try:
        def take(path, digest=None):
            raw = read(path, digest)
            inputs[str(path)] = identity(raw)
            return raw
        def snapshot(path, raw):
            need(str(path) not in snapshots, 'duplicate snapshot path')
            save(path, raw)
            snapshots[str(path)] = raw
        adapter_raw = take(Path(__file__).resolve())
        graph_raw = take(base / 'brk-mlock-analysis-01/report.json', BASE_GRAPH_SHA)
        graph_review_raw = take(base / 'brk-mlock-analysis-seal/independent-review.json', BASE_GRAPH_REVIEW_SHA)
        compilation_raw = take(compiled / 'report.json', COMPILE_REPORT_SHA)
        compile_review_raw = take(args.accounting_review.resolve(), COMPILE_REVIEW_SHA)
        reader_raw = take(base / 'shared-frame-graph-work/tools/check_disk_init_shared_frame_graph.py', GRAPH_READER_SHA)
        scalar_raw = take(base / 'restored-frame-toolchains-49924428696/retained/ext2-syscall-vm-views-compiler/inputs/tests/hia_link_scalar_support.py', SCALAR_SHA)
        linker = Path('/usr/bin/x86_64-linux-gnu-ld.bfd')
        linker_raw = take(linker, LINKER_SHA)
        graph, graph_review = json.loads(graph_raw), json.loads(graph_review_raw)
        compilation, compile_review = json.loads(compilation_raw), json.loads(compile_review_raw)
        need(graph['status'] == 'PASS' and graph['candidate_object_count'] == 96
             and graph['unique_exports'] == 107 and graph['import_record_count'] == 93
             and graph['actual_external_CALL_relocations'] == 130, 'fixed prior graph result')
        need(graph_review['status'] == 'PASS' and graph_review['blocking_findings'] == []
             and graph_review['original_report'] == identity(graph_raw)
             and graph_review['candidate_objects'] == 96 and graph_review['unique_exports'] == 107
             and graph_review['typed_import_records'] == 93
             and graph_review['external_CALL_relocations'] == 130, 'fixed prior graph independent review')
        need(compilation['status'] == 'PASS' and compilation['actual_original_compiler_calls'] == 4
             and compilation['scope']['subject_entries'] == compilation['scope']['linker_calls'] == 0,
             'fixed actual original accounting compiler receipt')
        need(compile_review['status'] == 'PASS' and compile_review['blocking_findings'] == []
             and compile_review['original_report'] == identity(compilation_raw)
             and compile_review['confirmed_original_compiler_invocations'] == 4,
             'fixed independent original accounting object review')
        readers = pure_readers(reader_raw, scalar_raw)
        elf, object_record, signature = readers['elf'], readers['object_record'], readers['signature']
        objects = []
        for old in graph['candidate_objects']:
            path = base / 'brk-mlock-analysis-01/objects' / (old['label'] + '.o')
            raw = take(path, old['identity']['sha256'])
            row = object_record(raw, elf, old['label'], 'retained-from-exact-96-object-graph', path)
            for key in ('identity', 'text', 'exports', 'metadata'):
                need(row[key] == old[key], 'original graph object differs: ' + key)
            objects.append((row, output / 'objects' / (row['label'] + '.o'), raw))
        need(len(objects) == 96, 'all prior objects preserved without replacement')
        for profile in ('disabled', 'enabled'):
            label, digest, export = OBJECTS[profile]
            path = compiled / profile / 'original.o'
            raw = take(path, digest)
            need(identity(raw) == compilation['profiles'][profile]['object']
                 == compile_review['independently_checked_objects'][profile]['object']
                 and compilation['profiles'][profile]['complete_outputs_identical'] is True,
                 'compiled accounting object and independent review binding')
            row = object_record(raw, elf, label, 'original-vm-stat-account-compiler-output', path)
            need(set(row['exports']) == {export} and set(row['metadata']['exports']) == {export}
                 and row['metadata']['imports'] == {} and row['metadata']['relocations'] == []
                 and row['metadata']['section'] == '.hia.abi', 'closed accounting object')
            expected = row['metadata']['exports'][export]
            need(signature(expected) == ([6, 7], 3, 14) and expected['contract'] == 1,
                 'unchanged readbuf/mutbuf u32 accounting signature')
            objects.append((row, output / 'objects' / (label + '.o'), raw))
        need(len(objects) == 98, 'candidate object count')
        definitions = {}
        for row, path, raw in objects:
            save(path, raw)
            for name in row['exports']:
                need(name not in definitions, 'duplicate exported symbol: ' + name)
                definitions[name] = row
        need(len(definitions) == 109, 'unique export count')
        imports, calls = [], []
        for row, _, _ in objects:
            for name, imported in row['metadata']['imports'].items():
                need(name in definitions, 'undefined import: ' + name)
                provider = definitions[name]
                if name in readers['TERMINALS']:
                    terminal = graph['terminal_byte_bindings'][name]
                    need(signature(imported) == tuple(readers['TERMINALS'][name]), 'fixed terminal signature')
                    need(provider['identity'] == terminal['identity'] and provider['text'] == terminal['text']
                         and provider['exports'][name]['value'] == terminal['entry_offset'], 'exact terminal bytes and entry')
                    binding = 'fixed-original-terminal-bytes'
                else:
                    need(name in provider['metadata']['exports']
                         and signature(imported) == signature(provider['metadata']['exports'][name]),
                         'typed provider signature: ' + name)
                    binding = 'exact-typed-metadata'
                rels = [r for r in row['metadata']['relocations'] if r['name'] == name]
                need(len(rels) == imported['calls'], 'CALL count for import')
                imports.append({'caller': row['label'], 'name': name, 'provider': provider['label'],
                                'signature': imported, 'binding': binding, 'CALL_relocations': rels})
            calls += [{'caller': row['label'], **r} for r in row['metadata']['relocations']]
        need(len(imports) == 93 and len(calls) == 130, 'complete import and external CALL inventory')
        report.update(candidate_object_count=98, retained_prior_objects=96, unique_exports=109,
                      import_record_count=93, actual_external_CALL_relocations=130,
                      candidate_objects=[row for row, _, _ in objects], retired_objects=[],
                      import_bindings=imports, undefined_imports=[], duplicate_exports=[],
                      terminal_byte_bindings=graph['terminal_byte_bindings'],
                      graph_parent=identity(graph_raw), graph_parent_review=identity(graph_review_raw),
                      compiler_receipt=identity(compilation_raw),
                      independent_compiler_review=identity(compile_review_raw))
        for name, raw in [('base-graph-report.json', graph_raw), ('base-graph-independent-review.json', graph_review_raw),
                          ('original-compile-report.json', compilation_raw),
                          ('accounting-compile-independent-review.json', compile_review_raw),
                          ('graph-reader.py', reader_raw), ('scalar-reader.py', scalar_raw),
                          ('linker', linker_raw), ('adapter.py', adapter_raw)]:
            snapshot(output / 'inputs' / name, raw)
        image_raw = static_link(linker, output, objects, report)
        report.update(bind_image(image_raw, objects, readers))
        for path, ident in inputs.items():
            need(identity(read(Path(path))) == ident, 'fixed input changed')
        for row, path, raw in objects:
            need(read(path) == raw and identity(raw) == row['identity'], 'saved graph object changed')
        for path, raw in snapshots.items():
            need(read(Path(path)) == raw, 'original snapshot changed')
        for stream in ('stdout', 'stderr'):
            need(identity(read(output / ('link.' + stream))) == report['commands'][0][stream], 'link stream changed')
        need(read(output / 'analysis.elf') == image_raw, 'analysis image changed')
        need(read(output / 'inputs/adapter.py') == Path(__file__).read_bytes() == adapter_raw, 'adapter changed')
        need(len(report['commands']) == 1 and report['commands'][0]['started']
             and report['commands'][0]['exit_code'] == 0, 'one actual static linker call')
        report.update(actual_static_linker_calls=1, original_inputs=inputs, all_inputs_reread=True,
                      original_snapshots={p: identity(r) for p, r in snapshots.items()},
                      all_snapshots_final_whole_byte_reread=True,
                      artifacts=inventory(output), status='PASS')
        need(inventory(output) == report['artifacts'], 'final output inventory changed')
        save(output / 'report.json', serialize(report))
        print(json.dumps({'status': 'PASS', 'objects': 98, 'exports': 109, 'imports': 93, 'CALLs': 130,
                          'static_linker_calls': 1, 'image': report['image'], 'subject_entries': 0}))
    except BaseException as exc:
        report.update(status='FAILED', error_type=type(exc).__name__, error=str(exc), original_inputs=inputs)
        try:
            (output / 'report.json').unlink(missing_ok=True)
        except OSError as secondary:
            report['cleanup_error'] = str(secondary)
        try:
            report['artifacts'] = inventory(output)
        except BaseException as secondary:
            report['inventory_error'] = str(secondary)
        try:
            save(output / 'report.json', serialize(report))
        except BaseException:
            try:
                (output / 'report.json').unlink(missing_ok=True)
            except OSError:
                pass
        raise


if __name__ == '__main__':
    main()
