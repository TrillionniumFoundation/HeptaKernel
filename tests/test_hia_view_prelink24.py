#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the separate native 24-object gate, including its workspace bounds."""
from __future__ import annotations
import argparse
import ctypes as C
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_hia_view_prelink24 as author
import bootstrap_hia_link_views as bootstrap
import hia_view_prelink24 as profile
from hia_link_scalar_support import elf, load_gate as raw_load_gate, sha
from hia_link_views_support import (HEADER, VIEWS, bundle, call_module, gate_call_guarded,
                                    module, observe_views, parameter_ffi, weighted_lengths)
from hia_object_snapshot import sealed_objects, verify_originals
from test_hia_link_scalar import compile_object, observe_generic
from test_hia_link_views import malformed_bundles


def raw_objects(payload):
    count = struct.unpack_from('<Q', payload, 8)[0]
    result = []
    for i in range(count):
        start, size = struct.unpack_from('<QQ', payload, 16 + 16 * i)
        result.append(payload[start:start + size])
    return result


def inspect_order(raws, output):
    """Independent symbol graph oracle: every provider precedes every user."""
    exports, imports = {}, []
    records, relocations = 0, 0
    for i, raw in enumerate(raws):
        sections = elf(raw)['sections']
        meta = sections['.hia.abi']['data']
        count = struct.unpack_from('<Q', meta, 16)[0]
        records += count
        relocations += sections['.rela.text']['size'] // 24
        for r in range(count):
            at = 32 + r * 320
            kind, size = struct.unpack_from('<QQ', meta, at)
            name = meta[at + 168:at + 168 + size].decode()
            if kind == 2:
                assert name not in exports
                exports[name] = i
            else:
                assert kind == 1
                imports.append((i, name))
    assert output[:8] == b'HIALVO01'
    assert struct.unpack_from('<QQQ', output, 8) == (len(raws), records, relocations)
    order = list(struct.unpack_from('<' + 'Q' * len(raws), output, 32))
    assert sorted(order) == list(range(len(raws)))
    assert output[32 + 8 * len(raws):] == bytes(224 - 8 * len(raws))
    positions = {value: i for i, value in enumerate(order)}
    for caller, name in imports:
        assert positions[exports[name]] < positions[caller], (name, exports[name], caller, order)
    return dict(objects=len(raws), records=records, relocations=relocations,
                order=order, independent_dependency_edges=len(imports),
                all_providers_precede_users=True, unused_output_zero=True)


def compact_memory(memory):
    return {name: {key: value for key, value in row.items() if key != 'payload_hex'}
            for name, row in memory.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'compiler-dir', 'core-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--observed-bundle', type=Path, action='append', default=[])
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler_dir.resolve() / 'compiler-rebuilt-2'
    lock = profile.load_lock()
    paths = {Path(__file__), profile.SOURCE, profile.LOCK_PATH,
             ROOT / 'tools/hia_view_prelink24.py', ROOT / 'tools/author_hia_view_prelink24.py',
             ROOT / 'tools/hia_view_prelink24.mk', ROOT / 'docs/native-hia-view-prelink24.md',
             ROOT / 'tests/test_hia_link_views.py', ROOT / 'tests/test_hia_link_scalar.py',
             ROOT / 'tests/hia_link_views_support.py', ROOT / 'tests/hia_link_scalar_support.py',
             ROOT / 'tools/hia_object_snapshot.py', ROOT / 'tools/hia_link_scalar_overlay.py',
             ROOT / 'tools/bootstrap_hia_link_views.py', ROOT / 'tools/bootstrap_hia_link_scalar.py',
             ROOT / 'tools/bootstrap_hia_kernel.py', ROOT / 'tools/hia_link_views_overlay.py',
             *(ROOT / 'compatibility').glob('*lock.json'),
             *(ROOT / p for p in lock['preserved_inputs'])}
    frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
    for path in paths:
        target = args.output / 'inputs' / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    report = dict(schema='heptakernel.native-hia-view-prelink24.v1', status='FAIL',
                  source_inputs=frozen, full_linux_acceptance='HOLD', guest_executions=0,
                  formal_compiler_or_object_provenance_proof=False, general_ownership_proof=False,
                  object_capacity=24, abi_record_capacity=1024, layout=author.validate_layout(),
                  objects=[], gate_observations=[], original_gate_observations=[],
                  native_gate_controls=[], actual_calls=[], external_regressions=[])
    libraries = []

    def save():
        (args.output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')

    def compile(name, source):
        obj, receipt = compile_object(args.output, name, source, compiler=compiler)
        report['objects'].append(receipt)
        save()
        return obj

    def observe(name, payload, expected, *, selected=None, output_size=256,
                scratch_size=65536, category='gate_observations'):
        function = gate if selected is None else selected
        prefix = args.output / name
        prefix.with_suffix('.bundle').write_bytes(payload)
        code, answer, workspace, memory = gate_call_guarded(function, payload,
            output_size=output_size, scratch_size=scratch_size)
        prefix.with_suffix('.gate-output').write_bytes(answer)
        prefix.with_suffix('.gate-workspace').write_bytes(workspace)
        row = dict(name=name, expected=expected, actual=code, input_sha256=sha(payload),
                   output_sha256=sha(answer), workspace_sha256=sha(workspace),
                   output_bytes=output_size, workspace_bytes=scratch_size,
                   memory=compact_memory(memory), mutated_provider_code_executed=False,
                   refusal_output_unchanged=answer == b'\xa5' * output_size if expected else None)
        report[category].append(row)
        save()
        assert code == expected, row
        if expected:
            assert answer == b'\xa5' * output_size, row
        else:
            row['native_acceptance'] = inspect_order(raw_objects(payload), answer)
        save()
        return row

    try:
        report['compiler_qualification'] = bootstrap.validate_compiler(args.compiler_dir)
        report['upstream'] = bootstrap.validate_upstream(args.root)
        for old in (False, True):
            directory = args.output / ('reproduce-old' if old else 'reproduce-24')
            script = 'author_hia_view_prelink.py' if old else 'author_hia_view_prelink24.py'
            command = [sys.executable, '-I', '-S', '-B', str(ROOT / 'tools' / script),
                       '--root', str(args.root.resolve()), '--output', str(directory)]
            result = subprocess.run(command, capture_output=True, timeout=120)
            (args.output / (directory.name + '.stdout')).write_bytes(result.stdout)
            (args.output / (directory.name + '.stderr')).write_bytes(result.stderr)
            assert result.returncode == 0, result.stderr.decode(errors='replace')
            expected = ROOT / 'src/hia_view_prelink.hepta' if old else profile.SOURCE
            assert (directory / 'prelink.hepta').read_bytes() == expected.read_bytes()
        report['authoring_reproduces_both_separate_sources'] = True
        for name in ('native-gate', 'repeated-gate'):
            directory = args.output / name
            directory.mkdir()
            library, function, receipt = profile.load_gate(directory, args.core_compiler)
            libraries.append(library)
            if name == 'native-gate':
                gate, report['native_gate'] = function, receipt
            else:
                assert receipt == report['native_gate']
        report['empty_PATH_identical_native_compiles'] = 2
        old_dir = args.output / 'original-gate'
        old_dir.mkdir()
        library, old_gate, report['original_gate'] = raw_load_gate(old_dir,
            ROOT / 'src/hia_view_prelink.hepta', args.core_compiler)
        libraries.append(library)

        chain = []
        for i in range(25):
            name = f'view_node_{i:02}'
            source = (weighted_lengths(name, VIEWS, mutate=True, effects='read,write,trap') if i == 0
                      else call_module(name, f'view_node_{i - 1:02}', VIEWS, effects='read,write,trap'))
            chain.append(compile(name, source))
        for count in (1, 2, 16, 17, 18, 23, 24):
            objects = chain[:count]
            orders = [list(range(count)), list(reversed(range(count)))]
            shuffled = list(range(count))
            random.Random(7183 + count).shuffle(shuffled)
            orders.append(shuffled)
            for i, order in enumerate(orders):
                observe(f'capacity-{count}-order-{i}', bundle([objects[j].read_bytes() for j in order]), 0)
            observe(f'original-capacity-{count}', bundle([p.read_bytes() for p in objects]),
                    0 if count <= 16 else 2, selected=old_gate, category='original_gate_observations')
        over = observe('capacity-25-refused', bundle([p.read_bytes() for p in chain]), 2)
        assert over['workspace_sha256'] == sha(b'\x5a' * 65536)
        report['capacity_refusal_precedes_workspace_writes'] = True

        # Keep the admitted and linked bytes sealed throughout actual execution.
        objects = list(reversed(chain[:24]))
        linked_dir = args.output / 'chain-linked'
        linked_dir.mkdir()
        with sealed_objects(objects, [sha(p.read_bytes()) for p in objects]) as snapshot:
            observe('sealed-chain-admission', bundle(snapshot['payloads']), 0)
            binding = observe_generic(linked_dir, snapshot['paths'], 'view_node_23',
                parameter_ffi(VIEWS), C.c_uint64, [], pass_fds=snapshot['descriptors'])
            assert [r['object_sha256'] for r in binding['bindings']] == snapshot['sha256']
            library = C.CDLL(str(linked_dir / 'view_node_23.so'))
            libraries.append(library)
            function = library.view_node_23
            function.argtypes, function.restype = parameter_ffi(VIEWS), C.c_uint64
            for guard in (False, True):
                for values in ([b'abc', b'12345', b'1234567'], [b'', b'', b''],
                               [bytes(range(17)), b'z' * 9, b'q' * 5]):
                    take = min(len(values[0]), len(values[1]))
                    changed = {1: values[0][:take] + values[1][take:], 2: b'[' * len(values[2])}
                    expected = len(values[0]) + 3 * len(values[1]) + 7 * len(values[2])
                    report['actual_calls'].append(observe_views(function, VIEWS, values, expected,
                        expected_payloads=changed, guard_end=guard))
            verify_originals(objects, snapshot['payloads'])
            report['sealed_chain_link'] = dict(binding=binding, immutable_link_inputs=True,
                admitted_objects_match_linked_objects=True, linux_memfd_seals=snapshot['seals'])

        inert = [compile(f'inert-{i:02}', module(f'inert_{i:02}', [], 'u64',
            f'  value:u64 = const() {{"value":{i}}}\n  ret(value)\n')) for i in range(22)]
        provider = compile('edge-provider', weighted_lengths('edge_provider', VIEWS, effects='read,write,trap'))
        caller = compile('edge-caller', call_module('edge_caller', 'edge_provider', VIEWS, effects='read,write,trap'))
        late = [*inert, provider, caller]
        observe('late-edge-22-to-23', bundle([p.read_bytes() for p in late]), 0)
        mismatches = {
            'view-kind': weighted_lengths('edge_provider', ['readbuf', 'readbuf', 'mutbuf'], effects='read,write,trap'),
            'view-order': weighted_lengths('edge_provider', ['mutbuf', 'readbuf', 'mutbuf'], effects='read,write,trap'),
            'effects': weighted_lengths('edge_provider', VIEWS),
            'result': module('edge_provider', VIEWS, 'u32', '  value:u32 = const() {"value":0}\n  ret(value)\n', effects='read,write,trap'),
            'arity': weighted_lengths('edge_provider', ['readbuf', 'mutbuf'], effects='read,write,trap'),
        }
        mismatch_payload = None
        for name, source in mismatches.items():
            wrong = compile('wrong-' + name, source)
            payload = bundle([p.read_bytes() for p in [*inert, wrong, caller]])
            observe('late-signature-' + name, payload, 8)
            if name == 'effects':
                mismatch_payload = payload
        observe('late-duplicate-export', bundle([p.read_bytes() for p in [*inert, provider, provider]]), 9)
        missing = compile('missing-caller', call_module('edge_missing_caller', 'no_such_provider', VIEWS))
        observe('late-unresolved-import', bundle([p.read_bytes() for p in [*inert, provider, missing]]), 10)
        cycle_a = compile('cycle-a', call_module('cycle_a', 'cycle_b', VIEWS))
        cycle_b = compile('cycle-b', call_module('cycle_b', 'cycle_a', VIEWS))
        observe('late-cycle', bundle([p.read_bytes() for p in [*inert, cycle_a, cycle_b]]), 11)

        for name, payload, expected, size, work in malformed_bundles(provider, caller):
            if name == 'too-many-objects':
                name = 'declared-17-with-two-entry-table'
            observe('original-parser-' + name, payload, expected, output_size=size, scratch_size=work)

        raw_late = bundle([p.read_bytes() for p in late])
        start = struct.unpack_from('<Q', raw_late, 16 + 23 * 16)[0]
        sections = elf(caller.read_bytes())['sections']
        sh = start + struct.unpack_from('<Q', caller.read_bytes(), 40)[0]
        abi = start + sections['.hia.abi']['offset']
        relocation = start + sections['.rela.text']['offset']
        call_offset = struct.unpack_from('<Q', raw_late, relocation)[0]
        maximum = (1 << 64) - 1
        corruptions = (
            ('ELF-class', start + 4, 1, 1, 3),
            ('ELF-machine', start + 18, 0, 2, 3),
            ('section-overflow', start + 40, maximum, 8, 3),
            ('text-flags', sh + 64 + 8, 0, 8, 4),
            ('record-count', abi + 16, maximum, 8, 5),
            ('view-contract', abi + 32 + 312, 0, 8, 5),
            ('effect-bit', abi + 32 + 32, 1, 8, 5),
            ('symbol', abi + 32 + 296, maximum, 8, 5),
            ('relocation-offset', relocation, maximum, 8, 7),
            ('relocation-addend', relocation + 16, maximum - 2, 8, 7),
            ('relocation-type', relocation + 8, 1, 4, 7),
            ('call-opcode', start + sections['.text']['offset'] + call_offset - 1, 144, 1, 7),
        )
        opcode_payload = None
        for name, at, value, size, expected in corruptions:
            data = bytearray(raw_late)
            data[at:at + size] = value.to_bytes(size, 'little')
            observe('object-23-' + name, bytes(data), expected)
            if name == 'call-opcode':
                opcode_payload = bytes(data)

        # Exercise both the last descriptor and the final ABI record at40928.
        dense = []
        for i, count in enumerate([128] * 7 + [7] * 16 + [16]):
            names = [f'dense_{i:02}_{j:03}' for j in range(count)]
            source = HEADER + 'exports(' + ','.join(names) + ')\n'
            source += ''.join(f'fn {name}() -> (u64) effects() entry(start)\nblock start()\n'
                              f'  value:u64 = const() {{"value":{j}}}\n  ret(value)\nend\n'
                              for j, name in enumerate(names))
            dense.append(compile(f'dense-{i:02}', source.encode()))
        dense_row = observe('record-capacity-1024', bundle([p.read_bytes() for p in dense]), 0)
        assert dense_row['native_acceptance']['records'] == 1024
        tail = source.replace('exports(', 'exports(dense_extra,', 1)
        tail += 'fn dense_extra() -> (u64) effects() entry(start)\nblock start()\n  value:u64 = const() {"value":0}\n  ret(value)\nend\n'
        over_records = compile('dense-overflow', tail.encode())
        observe('record-capacity-1025-refused', bundle([p.read_bytes() for p in [*dense[:-1], over_records]]), 5)

        permutation = list(range(24))
        random.Random(7207).shuffle(permutation)
        valid_control = bundle([chain[i].read_bytes() for i in permutation])
        for control in author.CONTROLS:
            directory = args.output / ('control-' + control)
            result = subprocess.run([sys.executable, '-I', '-S', '-B',
                str(ROOT / 'tools/author_hia_view_prelink24.py'), '--root', str(args.root.resolve()),
                '--output', str(directory), '--control', control], capture_output=True, timeout=120)
            assert result.returncode == 0, result.stderr.decode(errors='replace')
            native_dir = directory / 'native'
            native_dir.mkdir()
            library, broken, receipt = raw_load_gate(native_dir, directory / 'prelink.hepta', args.core_compiler)
            libraries.append(library)
            payload = (mismatch_payload if control == 'skip-signature' else
                       opcode_payload if control == 'wrong-call-opcode' else valid_control)
            code, answer, workspace, memory = gate_call_guarded(broken, payload)
            directory.joinpath('bundle.bin').write_bytes(payload)
            directory.joinpath('output.bin').write_bytes(answer)
            directory.joinpath('workspace.bin').write_bytes(workspace)
            if control in ('skip-signature', 'wrong-call-opcode'):
                detected = code == 0
            elif code != 0:
                detected = True
            else:
                try:
                    inspect_order(raw_objects(payload), answer)
                    detected = False
                except AssertionError:
                    detected = True
            row = dict(name=control, actual=code, detected=detected,
                native_gate=receipt, source_authored_as_hia=True, machine_code_patched=False,
                incorrect_provider_code_executed=False, input_sha256=sha(payload),
                output_sha256=sha(answer), workspace_sha256=sha(workspace),
                memory=compact_memory(memory))
            report['native_gate_controls'].append(row)
            save()
            assert detected, row

        for i, path in enumerate(args.observed_bundle):
            payload = path.read_bytes()
            observe(f'external-original-{i}', payload, 2, selected=old_gate,
                    category='original_gate_observations')
            row = observe(f'external-24-{i}', payload, 0, category='external_regressions')
            row['source_bundle'] = str(path.resolve())
        assert {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)} == frozen
        assert bootstrap.validate_upstream(args.root) == report['upstream']
        assert profile.load_lock() == lock
        assert sha(compiler.read_bytes()) == bootstrap.load_lock()['compiler_sha256']
        assert sha(args.core_compiler.read_bytes()) == lock['compiler_sha256']
        report.update(status='PASS', source_and_compilers_reread_unchanged=True,
            original_16_object_gate_and_locks_unchanged=True,
            all_refusals_preserve_entire_output=True,
            all_guarded_inputs_and_buffer_canaries_unchanged=True)
        print(json.dumps(dict(status='PASS', admissions=len(report['gate_observations']),
            controls=len(report['native_gate_controls']), native_calls=len(report['actual_calls']),
            external_regressions=len(report['external_regressions'])), sort_keys=True))
    except Exception as error:
        report['error'] = repr(error)
        raise
    finally:
        save()


if __name__ == '__main__':
    main()
