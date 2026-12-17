#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link one fixed graph for byte/stack observation; never load or enter it."""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import struct
import subprocess
import time

REPORT_SHA = 'b636ec090cb009d9941ba49a98d6c35f820a2240c268c480f9a4df4ace472307'
LINKER_SHA = 'd2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b'
SCALAR_SHA = 'a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def read(path, digest):
    need(path.is_file() and not path.is_symlink(), 'regular fixed input')
    raw = path.read_bytes()
    need(identity(raw)['sha256'] == digest, 'input mismatch: ' + str(path))
    return raw


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(path.read_bytes() == raw, 'output mismatch')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('graph', 'scalar', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--linker', type=Path, default=Path('/usr/bin/x86_64-linux-gnu-ld.bfd'))
    args = p.parse_args()
    need(__debug__ and not args.output.exists(), 'new output and enabled assertions')
    graph_raw = read(args.graph / 'report.json', REPORT_SHA)
    graph = json.loads(graph_raw)
    need(graph['status'] == 'PASS' and graph['candidate_object_count'] == 93
         and not graph['undefined_imports'] and not graph['duplicate_exports'], 'candidate graph')
    scalar_raw = read(args.scalar, SCALAR_SHA)
    nodes = [node for node in ast.parse(scalar_raw).body if isinstance(node, ast.FunctionDef) and node.name == 'elf']
    need(len(nodes) == 1, 'pure original ELF reader')
    scope = {'struct': struct}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<pure-original-ELF-reader>', 'exec'), scope)
    elf = scope['elf']
    linker_raw = read(args.linker, LINKER_SHA)
    objects = []
    for row in graph['candidate_objects']:
        path = args.graph / 'objects' / (row['label'] + '.o')
        raw = read(path, row['identity']['sha256'])
        need(identity(raw) == row['identity'], 'complete original object')
        objects.append((row, path, raw))
    args.output.mkdir(parents=True)
    report = {'schema': 'heptakernel.shared-frame-analysis-link.v1', 'status': 'STARTED',
              'graph_report': identity(graph_raw), 'linker': identity(linker_raw),
              'commands': [], 'subject_entries': 0, 'native_prelink_entries': 0,
              'native_libraries_loaded': 0, 'guest_executions': 0,
              'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}
    report_path = args.output / 'report.json'
    try:
        write(args.output / 'inputs/graph-report.json', graph_raw)
        write(args.output / 'inputs/adapter.py', Path(__file__).read_bytes())
        write(args.output / 'inputs/scalar-reader.py', scalar_raw)
        write(args.output / 'inputs/linker', linker_raw)
        image_path = args.output / 'analysis.elf'
        argv = [str(args.linker), '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
                '-e', '0', '-o', str(image_path)] + [str(path) for _, path, _ in objects]
        command = {'argv': argv, 'environment': {'PATH': '', 'LC_ALL': 'C'},
                   'cwd': str(args.output), 'started': False, 'timeout_seconds': 60}
        report['commands'].append(command)
        started = time.monotonic()
        with (args.output / 'link.stdout').open('xb') as out, (args.output / 'link.stderr').open('xb') as err:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       env=command['environment'], cwd=args.output, close_fds=True)
            command['started'] = True
            try:
                process.wait(timeout=60)
            except BaseException:
                process.kill()
                process.wait()
                raise
            finally:
                command['exit_code'] = process.returncode
                command['seconds'] = round(time.monotonic() - started, 6)
        for name in ('stdout', 'stderr'):
            path = args.output / ('link.' + name)
            path.chmod(0o600)
            command[name] = identity(path.read_bytes())
        need(process.returncode == 0 and command['stderr']['bytes'] == 0, 'static linker refused')
        image_path.chmod(0o600)
        image_raw = image_path.read_bytes()
        image = elf(image_raw)
        need(struct.unpack_from('<HH', image_raw, 16) == (3, 62)
             and struct.unpack_from('<Q', image_raw, 24)[0] == 0, 'analysis-only ELF image')
        need(not any(s['section'] == 0 for s in image['symbols'].values()), 'undefined linked symbol')
        need(not any(s['type'] in (4, 9) and s['size'] for s in image['sections'].values()), 'runtime relocations remain')
        whole_text = image['sections']['.text']
        text_base = whole_text['address']
        definitions = {name: symbol['value'] for name, symbol in image['symbols'].items() if symbol['section'] != 0}
        spans, rewrites = [], []
        for row, path, raw in objects:
            before = elf(raw)
            bases = {definitions[name] - symbol['value'] for name, symbol in row['exports'].items()}
            need(len(bases) == 1, 'all original entry offsets agree')
            base = bases.pop()
            original_text = before['sections']['.text']['data']
            expected = bytearray(original_text)
            for relocation in row['metadata']['relocations']:
                offset = relocation['offset']
                target = definitions[relocation['name']]
                displacement = target + relocation['addend'] - (base + offset)
                need(-(1 << 31) <= displacement < (1 << 31), 'rel32 displacement range')
                expected[offset:offset + 4] = struct.pack('<i', displacement)
                rewrites.append({'caller': row['label'], 'name': relocation['name'],
                                 'operand_address': base + offset, 'target': target,
                                 'before_hex': original_text[offset:offset + 4].hex(),
                                 'after_hex': expected[offset:offset + 4].hex()})
            offset = base - text_base
            need(offset >= 0 and bytes(expected) == whole_text['data'][offset:offset + len(expected)],
                 'whole original text differs beyond declared CALL operands')
            for name, symbol in row['exports'].items():
                actual = image['symbols'][name]
                need(actual['value'] == base + symbol['value'] and actual['size'] == symbol['size'], 'linked export extent')
            spans.append({'label': row['label'], 'base': base, 'end': base + len(expected),
                          'original_text': identity(original_text), 'linked_text': identity(bytes(expected))})
        spans.sort(key=lambda row: row['base'])
        need(spans[0]['base'] == text_base and spans[-1]['end'] == text_base + whole_text['size'], 'complete text span')
        need(all(a['end'] <= b['base'] and b['base'] - a['end'] < 16 for a, b in zip(spans, spans[1:])), 'object text ordering/alignment')
        gaps = [{'start': a['end'], 'end': b['base'],
                 'hex': whole_text['data'][a['end'] - text_base:b['base'] - text_base].hex()}
                for a, b in zip(spans, spans[1:]) if a['end'] != b['base']]
        need(len(rewrites) == graph['actual_external_CALL_relocations'] == 130, 'complete relocation binding count')
        for row, path, raw in objects:
            need(read(path, row['identity']['sha256']) == raw, 'input object changed')
        need(read(args.graph / 'report.json', REPORT_SHA) == graph_raw
             and read(args.linker, LINKER_SHA) == linker_raw
             and read(args.scalar, SCALAR_SHA) == scalar_raw, 'tool/report changed')
        report.update(status='PASS', actual_static_linker_calls=1, image=identity(image_raw),
                      text=identity(whole_text['data']), text_virtual_address=text_base,
                      object_count=93, bound_object_texts=spans, bound_CALL_relocations=rewrites,
                      linker_alignment_gaps=gaps, linker_padding_instruction_semantics_checked=False,
                      full_integrated_stack_proved=False, assembly_object_included=False,
                      entire_object_texts_preserved_except_exact_declared_CALL_operands=True)
        write(report_path, (json.dumps(report, indent=2, sort_keys=True) + '\n').encode())
        print(json.dumps({'status': 'PASS', 'objects': 93, 'bound_CALL_relocations': 130,
                          'image': report['image'], 'subject_entries': 0}))
    except BaseException as error:
        report_path.unlink(missing_ok=True)
        report.update(status='FAILED', error_type=type(error).__name__, error=str(error))
        write(report_path, (json.dumps(report, indent=2, sort_keys=True) + '\n').encode())
        raise


if __name__ == '__main__':
    main()
