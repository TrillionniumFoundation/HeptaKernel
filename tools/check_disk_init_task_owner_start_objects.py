#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the fixed owner startup source and statically bind four objects.

Only the unchanged disjoint producer twice and the fixed linker once run.
No emitted entry, provider, prelink gate, library or guest is entered.
"""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import re
import struct
import subprocess
import time

PINS = {
    'source': 'c5bc0c9574c1a6732c6857a0a95e2ef1b0409b18f17cfc4229b4ae7aee912ebd',
    'abi': '620ebe5c130addf6cd00beac0ac6a3b460371f01bf4c941faf081ee8c9c9b2b2',
    'proof': '89e96977d259ecc23881bf036a483bd2963e82a217137624913d830593083f8d',
    'compiler': 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07',
    'readback': 'a753802c2e46d073bb43e086a13b93c004c6c4b5fb72c8936f2221d5c467bec7',
    'graph_reader': '20154e4d7fae1145cba643c66841f4fd75204919fcec68c9d61288046893cb8f',
    'frame_reader': 'fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5',
    'scalar': 'a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7',
    'linker': 'd2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b',
    'owner': '94899df041e7afa9ce65025e80a927499290b79cc1a42385697c10cc391d1b2d',
    'context': 'c0830a098e5606a4b6d1e6ff8c7e03488041cdafc1fde359b8b95790bd2e443a',
    'user_context': 'f63c1af8dcaf0ddcfc0b93bf8c11e6ccd4b8df8999dc07720cc0f31003c4b472',
}
EXPORT = 'native_disk_init_task_owner_start'
IMPORTS = {
    'native_disk_init_task_owner_preflight': ([6, 6, 6], 3, 10),
    'native_disk_init_context_start': ([6, 7], 1, 14),
    'native_disk_init_task_owner_publish': ([6, 6, 7], 3, 14),
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def save(path, raw, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(mode)
    need(path.read_bytes() == raw, 'saved bytes changed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('workspace', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    base, out = args.workspace.resolve(), args.output.absolute()
    need(__debug__ and not out.exists(), 'enabled assertions and fresh output')
    originals = {}

    def read(path, digest):
        need(path.is_file() and not path.is_symlink(), 'regular input: ' + str(path))
        raw = path.read_bytes()
        need(identity(raw)['sha256'] == digest, 'fixed input: ' + str(path))
        originals[str(path)] = identity(raw)
        return raw

    source_root = base / 'task-owner-compile-work'
    source = read(source_root / 'src/disk_init_task_owner_start.hepta', PINS['source'])
    abi_raw = read(source_root / 'compatibility/disk-init-task-owner-abi.json', PINS['abi'])
    proof_raw = read(source_root / 'compatibility/disk-init-task-owner-static-proof.json', PINS['proof'])
    abi, proof = json.loads(abi_raw), json.loads(proof_raw)
    need(abi['exports'][3] == {'effects': ['read', 'write', 'trap'], 'imports': list(IMPORTS),
         'machine_argument_words': 6, 'name': EXPORT, 'parameters': ['readbuf', 'mutbuf', 'mutbuf'],
         'result': 'u64', 'root_bytes': [80, 1280, 128]}, 'fixed coordinator declaration')
    need(source.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(' + EXPORT.encode() + b')\n')
         and source.count(b'fn ') == 1 and source.count(b' = call(') == 3
         and re.findall(rb'\{"function":"(\w+)"\}', source) == [name.encode() for name in IMPORTS], 'source call order')
    readback_raw = read(base / 'owner-start-disjoint-readback.json', PINS['readback'])
    selected = json.loads(readback_raw)
    toolchain = base / 'restored-owner-start-disjoint-compiler'
    actual = {path.relative_to(toolchain).as_posix() for path in toolchain.rglob('*') if path.is_file()}
    need(len(actual) == 47 and actual == set(selected['members']), 'whole original compiler file set')
    toolchain_bytes = {}
    for name, row in selected['members'].items():
        raw = read(toolchain / name, row['sha256'])
        need(identity(raw) == row, 'complete compiler identity')
        toolchain_bytes[name] = raw
    original = json.loads(toolchain_bytes['report.json'])
    need(original['status'] == 'PASS' and original['native_successor_rebuilds'] == 3
         and original['all_four_native_executables_byte_identical'] is True
         and original['source_and_producer_reread_unchanged'] is True, 'original release receipt')
    lock_raw = toolchain_bytes['inputs/compatibility/hia-link-disjoint-toolchain-lock.json']
    lock = json.loads(lock_raw)
    need(lock['profile'] == 'hepta.hia.program.disjoint.v1' and lock['compiler_sha256'] == PINS['compiler']
         and lock['compiler_bytes'] == 853923 and lock['metadata_contract'] == 1, 'original disjoint profile')
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        need(identity(toolchain_bytes[name])['sha256'] == PINS['compiler'] and len(toolchain_bytes[name]) == 853923, 'four original compiler bytes')
    for name, digest in original['source_inputs'].items():
        need(identity(toolchain_bytes['inputs/' + name])['sha256'] == digest, 'original release source: ' + name)
    for name, key in (('candidate/candidate-seed.hepta', 'seed_source_sha256'), ('candidate/candidate-self.hepta', 'compiler_source_sha256')):
        need(identity(toolchain_bytes[name])['sha256'] == lock[key], 'original compiler source')
    seed, successor = (toolchain_bytes['candidate/candidate-' + s + '.hepta'].split(b'\n', 1) for s in ('seed', 'self'))
    need(seed[1] == successor[1] and seed[0].decode() == lock['native_producer_input_header']
         and successor[0].decode() == lock['self_rebuild_input_header'], 'original compiler bootstrap header difference')
    scalar_raw = read(base / 'restored-frame-toolchains-49924428696/retained/ext2-syscall-vm-views-compiler/inputs/tests/hia_link_scalar_support.py', PINS['scalar'])
    graph_raw = read(base / 'shared-frame-graph-work/tools/check_disk_init_shared_frame_graph.py', PINS['graph_reader'])
    frame_raw = read(base / 'frame-object-compile-work/tools/check_disk_init_shared_frame_objects.py', PINS['frame_reader'])
    scope = {'struct': struct, 're': re, 'hashlib': hashlib}
    nodes = []
    for raw, names in ((scalar_raw, {'elf'}), (graph_raw, {'need', 'identity', 'metadata', 'object_record'}), (frame_raw, {'canonical_object'})):
        picked = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name in names]
        need({node.name for node in picked} == names, 'complete pure observation functions')
        nodes += picked
    scope.update(PROFILE={'.hia.abi': (b'HIALVW01', 1), '.hia.vabi': (b'HIAVMW01', 3),
                         '.hia.uabi': (b'HIAUVW01', 4), '.hia.aabi': (b'HIAACW01', 5)},
                 ELF_HEADER=struct.Struct('<16sHHIQQQIHHHHHH'), SECTION=struct.Struct('<IIQQQQIIQQ'), SYMBOL=struct.Struct('<IBBHQQ'))
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<fixed-pure-object-observers>', 'exec'), scope)
    elf, observe, canonical = scope['elf'], scope['object_record'], scope['canonical_object']
    inputs = {}
    for key, path in (('owner', base / 'task-owner-original-compile-01/original.o'),
                      ('context', base / 'shared-frame-candidate-graph-01/objects/original-83.o'),
                      ('user_context', base / 'shared-frame-candidate-graph-01/objects/original-52.o')):
        inputs[key] = (path, read(path, PINS[key]))
    linker = Path('/usr/bin/x86_64-linux-gnu-ld.bfd')
    linker_raw = read(linker, PINS['linker'])
    out.mkdir(parents=True)
    report = {'schema': 'heptakernel.task-owner-start-original-objects.v1', 'status': 'STARTED', 'commands': [],
              'source': identity(source), 'subject_entries': 0, 'provider_entries': 0,
              'native_library_loads': 0, 'native_prelink_entries': 0, 'guest_executions': 0,
              'runtime_activation': False, 'actual_owner_storage_bound': False,
              'actual_callsite_integrated': False, 'current_task_authority_established': False,
              'full_integrated_stack_proved': False, 'full_linux_acceptance': 'HOLD'}
    report_path = out / 'report.json'

    def run(argv, label, stdin=None):
        row = {'argv': [str(a) for a in argv], 'cwd': str(out), 'environment': {'PATH': '', 'LC_ALL': 'C'},
               'stdin': identity(stdin) if stdin is not None else None, 'started': False, 'timeout_seconds': 120}
        report['commands'].append(row)
        start = time.monotonic()
        with (out / (label + '.stdout')).open('xb') as output, (out / (label + '.stderr')).open('xb') as errors:
            process = subprocess.Popen(row['argv'], cwd=out, env=row['environment'],
                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=output, stderr=errors, close_fds=True)
            row['started'] = True
            try:
                process.communicate(stdin, timeout=120)
            except BaseException:
                process.kill()
                process.wait()
                raise
            finally:
                row.update(exit_code=process.returncode, seconds=round(time.monotonic() - start, 6))
        for stream in ('stdout', 'stderr'):
            path = out / (label + '.' + stream)
            path.chmod(0o600)
            row[stream] = identity(path.read_bytes())
        need(row['exit_code'] == 0 and row['stderr']['bytes'] == 0, 'original tool refused: ' + label)
        return (out / (label + '.stdout')).read_bytes()

    try:
        for name, raw in toolchain_bytes.items():
            save(out / 'inputs/toolchain' / name, raw)
        for name, raw in (('source.hepta', source), ('abi.json', abi_raw), ('proof.json', proof_raw),
                          ('disjoint-readback.json', readback_raw), ('graph-reader.py', graph_raw),
                          ('frame-reader.py', frame_raw), ('scalar-reader.py', scalar_raw),
                          ('adapter.py', Path(__file__).read_bytes()), ('linker', linker_raw)):
            save(out / 'inputs' / name, raw)
        compiler = out / 'inputs/invoked-original-compiler'
        save(compiler, toolchain_bytes['compiler-rebuilt-2'], mode=0o500)
        first = run([compiler], 'compile-1', source)
        second = run([compiler], 'compile-2', source)
        need(first == second, 'two original compiler outputs differ')
        save(out / 'objects/start.o', first)
        rows = [observe(first, elf, 'start', 'new-original-compile', out / 'objects/start.o')]
        fixed_meta = {'source_export_order': [EXPORT], 'source_import_order': list(IMPORTS),
                      'exports': {EXPORT: {'parameters': [6, 7, 7], 'result': 1, 'effects': 14, 'call_sites': 0}},
                      'imports': {name: {'parameters': sig[0], 'result': sig[1], 'effects': sig[2], 'call_sites': 1} for name, sig in IMPORTS.items()}}
        report['canonical_object'] = canonical(first, fixed_meta, {'section': '.hia.abi', 'magic': 'HIALVW01', 'contract': 1, 'records': 4, 'external_calls': 3})
        for key, (path, raw) in inputs.items():
            save(out / 'objects' / (key + '.o'), raw)
            rows.append(observe(raw, elf, key, 'retained-original-provider', path))
        providers = {}
        for row in rows:
            for name in row['exports']:
                need(name not in providers, 'duplicate provider')
                providers[name] = row
        bindings = []
        for row in rows:
            for name, declaration in row['metadata']['imports'].items():
                need(name in providers, 'undefined provider')
                exported = providers[name]['metadata']['exports'][name]
                need(all(declaration[key] == exported[key] for key in ('parameters', 'result', 'effects')), 'exact provider signature')
                bindings.append({'caller': row['label'], 'name': name, 'provider': providers[name]['label'], 'signature': declaration})
        need(len(providers) == 6 and len(bindings) == 4, 'four-object graph shape')
        image_path = out / 'analysis.elf'
        run([linker, '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack', '-e', '0', '-o', image_path,
             *[out / 'objects' / (row['label'] + '.o') for row in rows]], 'link')
        image_path.chmod(0o600)
        image_raw = image_path.read_bytes()
        image = elf(image_raw)
        need(struct.unpack_from('<HH', image_raw, 16) == (3, 62) and struct.unpack_from('<Q', image_raw, 24)[0] == 0, 'analysis ELF header')
        need(not any(symbol['section'] == 0 for symbol in image['symbols'].values())
             and not any(section['type'] in (4, 9) and section['size'] for section in image['sections'].values()), 'closed static link')
        text = image['sections']['.text']
        spans, changes = [], []
        for row in rows:
            obj = elf((out / 'objects' / (row['label'] + '.o')).read_bytes())
            starts = {image['symbols'][name]['value'] - symbol['value'] for name, symbol in row['exports'].items()}
            need(len(starts) == 1, 'original export offsets')
            start = starts.pop()
            wanted = bytearray(obj['sections']['.text']['data'])
            for relocation in row['metadata']['relocations']:
                at = relocation['offset']
                target = image['symbols'][relocation['name']]['value']
                value = target - 4 - (start + at)
                need(-(1 << 31) <= value < (1 << 31), 'rel32 range')
                wanted[at:at + 4] = struct.pack('<i', value)
                changes.append({'caller': row['label'], 'name': relocation['name'], 'operand_address': start + at, 'target': target, 'after_hex': wanted[at:at + 4].hex()})
            offset = start - text['address']
            need(offset >= 0 and text['data'][offset:offset + len(wanted)] == wanted, 'whole original text binding')
            for name, symbol in row['exports'].items():
                need(image['symbols'][name]['size'] == symbol['size'], 'original export size')
            spans.append({'label': row['label'], 'base': start, 'end': start + len(wanted), 'linked_text': identity(bytes(wanted))})
        need(len(changes) == 4, 'all four actual external CALL rewrites')
        for name, expected in originals.items():
            need(identity(Path(name).read_bytes()) == expected, 'original input changed')
        report.update(status='PASS', original_inputs=originals, objects=rows, import_bindings=bindings,
            exact_CALL_relocations=changes, bound_object_texts=spans, original_start_object=identity(first),
            analysis_image=identity(image_raw), actual_original_compiler_calls=2, actual_static_linker_calls=1,
            whole_original_text_bound_except_declared_CALL_operands=True)
        report['artifacts'] = {path.relative_to(out).as_posix(): identity(path.read_bytes())
                               for path in sorted(out.rglob('*')) if path.is_file()}
        save(report_path, (json.dumps(report, indent=2, sort_keys=True) + '\n').encode())
        print(json.dumps({'status': 'PASS', 'objects': 4, 'exports': 6, 'CALL_relocations': 4,
                          'original_compiler_calls': 2, 'static_linker_calls': 1,
                          'subject_entries': 0, 'object': report['original_start_object']}))
    except BaseException as error:
        report_path.unlink(missing_ok=True)
        report.update(status='FAILED', error_type=type(error).__name__, error=str(error))
        save(report_path, (json.dumps(report, indent=2, sort_keys=True) + '\n').encode())
        raise


if __name__ == '__main__':
    main()
