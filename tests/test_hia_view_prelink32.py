#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the independent 32-object HIA gate and preserve the 24-object gate."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import select
import signal
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_hia_view_prelink32 as author
import bootstrap_hia_link_views as bootstrap
import hia_view_prelink24 as previous
import hia_view_prelink32 as profile
from hia_link_scalar_support import elf, load_gate as raw_load_gate, sha
from hia_link_views_support import (HEADER, VIEWS, GuardedView, bundle, call_module, gate_call_guarded,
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
    """Independent ELF symbol graph oracle; no native workspace is consulted."""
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
    assert len(output) in (256, 320)
    assert output[:8] == b'HIALVO01'
    assert struct.unpack_from('<QQQ', output, 8) == (len(raws), records, relocations)
    order = list(struct.unpack_from('<' + 'Q' * len(raws), output, 32))
    assert sorted(order) == list(range(len(raws)))
    assert output[32 + 8 * len(raws):] == bytes(len(output) - 32 - 8 * len(raws))
    positions = {value: i for i, value in enumerate(order)}
    for caller, name in imports:
        assert positions[exports[name]] < positions[caller], (name, exports[name], caller, order)
    return dict(objects=len(raws), records=records, relocations=relocations,
        order=order, independent_dependency_edges=len(imports),
        all_providers_precede_users=True, unused_output_zero=True)


def compact_memory(memory):
    return {name: {key: value for key, value in row.items() if key != 'payload_hex'}
            for name, row in memory.items()}


def start_guard_call(function, raw):
    """Separate maps with a PROT_NONE page immediately before each root."""
    system = C.CDLL(None, use_errno=True)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    system.mprotect.restype = C.c_int
    roots = []
    try:
        for name, payload, readonly, salt in (
                ('input', raw, True, 0x63), ('output', b'\xa5' * 320, False, 0xa5),
                ('scratch', b'\x5a' * 65536, False, 0x5a)):
            accessible = max(mmap.PAGESIZE, ((len(payload) + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE)
            mapping = mmap.mmap(-1, accessible + 2 * mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            base = C.addressof(C.c_ubyte.from_buffer(mapping))
            mapping[mmap.PAGESIZE:mmap.PAGESIZE + accessible] = bytes([salt]) * accessible
            mapping[mmap.PAGESIZE:mmap.PAGESIZE + len(payload)] = payload
            initial = mapping[mmap.PAGESIZE:mmap.PAGESIZE + accessible]
            assert system.mprotect(base, mmap.PAGESIZE, 0) == 0
            assert system.mprotect(base + mmap.PAGESIZE + accessible, mmap.PAGESIZE, 0) == 0
            if readonly:
                assert system.mprotect(base + mmap.PAGESIZE, accessible, mmap.PROT_READ) == 0
            roots.append(dict(name=name, mapping=mapping, base=base, address=base + mmap.PAGESIZE,
                              length=len(payload), accessible=accessible, initial=initial))
        args = [value for root in roots for value in (root['address'], root['length'])]
        code = function(*args)
        observed = [C.string_at(root['address'], root['length']) for root in roots]
        assert observed[0] == raw
        memory = {}
        for root, value in zip(roots, observed):
            expected = value + root['initial'][root['length']:]
            actual = root['mapping'][mmap.PAGESIZE:mmap.PAGESIZE + root['accessible']]
            assert actual == expected
            memory[root['name']] = dict(logical_bytes=root['length'],
                expected_complete_mapping_sha256=sha(expected), observed_complete_mapping_sha256=sha(actual),
                complete_mapping_matches=True, exact_logical_start_has_prot_none_page=True)
        return code, observed[1], observed[2], memory
    finally:
        for root in roots:
            assert system.mprotect(root['base'], len(root['mapping']), mmap.PROT_READ | mmap.PROT_WRITE) == 0
            root['mapping'].close()


def no_touch_child(function, *, input_size, output_size=320, workspace_size=65536, header=None):
    """A child must return without touching inaccessible or read-only roots."""
    readfd, writefd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(readfd)
        try:
            system = C.CDLL(None, use_errno=True)
            system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            system.mprotect.restype = C.c_int
            mappings, addresses, mapped_bytes = [], [], {}
            for role, declared in zip(('input', 'output', 'workspace'),
                                      (input_size, output_size, workspace_size)):
                # Cover every byte of the finite tested roots.  UINT64_MAX is
                # a deliberately impossible shape; record the finite reserved
                # extent instead of claiming a full address-space mapping.
                finite = declared if declared <= 16777217 else 65536
                extent = max(mmap.PAGESIZE, ((finite + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE)
                mapping = mmap.mmap(-1, extent, prot=mmap.PROT_READ | mmap.PROT_WRITE)
                base = C.addressof(C.c_ubyte.from_buffer(mapping))
                if role == 'input' and header is not None:
                    mapping[:len(header)] = header
                    protection = mmap.PROT_READ
                else:
                    protection = 0
                assert system.mprotect(base, extent, protection) == 0
                mappings.append(mapping)
                addresses.append(base)
                mapped_bytes[role] = extent
            code = function(addresses[0], input_size, addresses[1], output_size,
                            addresses[2], workspace_size)
            os.write(writefd, json.dumps(dict(actual=code, mapped_bytes=mapped_bytes)).encode())
            os._exit(0)
        except BaseException as error:
            os.write(writefd, json.dumps(dict(error=repr(error))).encode())
            os._exit(1)
    os.close(writefd)
    try:
        if not select.select([readfd], [], [], 15)[0]:
            os.kill(pid, signal.SIGKILL)
        payload = os.read(readfd, 65536)
        _, status = os.waitpid(pid, 0)
    finally:
        os.close(readfd)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (status, payload)
    row = json.loads(payload)
    assert 'error' not in row, row
    return dict(**row, child_exit=0, inaccessible_output_and_workspace=True,
        inaccessible_input=header is None, readonly_input=header is not None,
        input_bytes=input_size, output_bytes=output_size, workspace_bytes=workspace_size)


def isolated_gate_call(function, raw):
    """Keep broken layout controls in a child; observe shared roots after exit."""
    roots = [GuardedView(raw, readonly=True, guard_end=True),
             GuardedView(b'\xa5' * 320, guard_end=True),
             GuardedView(b'\x5a' * 65536, guard_end=True)]
    readfd, writefd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(readfd)
        try:
            arguments = [value for root in roots for value in (root.address, root.length)]
            code = function(*arguments)
            os.write(writefd, json.dumps(dict(code=code)).encode())
            os._exit(0)
        except BaseException as error:
            os.write(writefd, json.dumps(dict(error=repr(error))).encode())
            os._exit(1)
    os.close(writefd)
    timed_out = False
    try:
        if not select.select([readfd], [], [], 15)[0]:
            timed_out = True
            os.kill(pid, signal.SIGKILL)
        message = os.read(readfd, 65536)
        _, status = os.waitpid(pid, 0)
        code = json.loads(message).get('code') if message else None
        process = dict(wait_status=status, timed_out=timed_out,
            exit_code=os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
            signal=os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
            source_authored_control_executed_in_child=True)
        if message and 'error' in json.loads(message):
            process['python_error'] = json.loads(message)['error']
        observed = [C.string_at(root.address, root.length) for root in roots]
        assert observed[0] == raw
        memory = {}
        for name, root, value in zip(('input', 'output', 'scratch'), roots, observed):
            expected = bytearray(root.initial)
            expected[root.offset:root.offset + root.length] = value
            whole = root.mapping[root.prefix:root.prefix + root.accessible_size]
            memory[name] = dict(logical_bytes=root.length,
                observed_complete_mapping_sha256=sha(whole),
                expected_complete_mapping_sha256=sha(bytes(expected)),
                complete_mapping_matches=whole == bytes(expected),
                canaries_unchanged=whole == bytes(expected),
                exact_logical_end_has_prot_none_page=True)
        return code, observed[1], observed[2], memory, process
    finally:
        os.close(readfd)
        for root in roots:
            root.close()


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
        ROOT / 'tools/hia_view_prelink32.py', ROOT / 'tools/author_hia_view_prelink32.py',
        ROOT / 'tools/hia_view_prelink32.mk', ROOT / 'docs/native-hia-view-prelink32.md',
        ROOT / 'tests/test_hia_view_prelink24.py', ROOT / 'tests/test_hia_link_views.py',
        ROOT / 'tests/test_hia_link_scalar.py', ROOT / 'tests/hia_link_views_support.py',
        ROOT / 'tests/hia_link_scalar_support.py', ROOT / 'tools/hia_object_snapshot.py',
        ROOT / 'tools/hia_link_scalar_overlay.py', ROOT / 'tools/bootstrap_hia_link_views.py',
        ROOT / 'tools/bootstrap_hia_link_scalar.py', ROOT / 'tools/bootstrap_hia_kernel.py',
        ROOT / 'tools/hia_link_views_overlay.py', *(ROOT / 'compatibility').glob('*lock.json'),
        *(ROOT / p for p in lock['preserved_inputs'])}
    frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
    for path in paths:
        target = args.output / 'inputs' / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    external = [(path.resolve(), path.read_bytes()) for path in args.observed_bundle]
    report = dict(schema='heptakernel.native-hia-view-prelink32.v1', status='FAIL',
        source_inputs=frozen, full_linux_acceptance='HOLD', guest_executions=0,
        formal_compiler_or_object_provenance_proof=False, general_ownership_proof=False,
        object_capacity=32, abi_record_capacity=1024, output_bytes=320, workspace_bytes=65536,
        layout=author.validate_layout(), objects=[], gate_observations=[],
        previous_gate_observations=[], profile_parity=[], native_gate_controls=[],
        actual_calls=[], external_regressions=[], protected_no_touch=[])
    libraries = []

    def save():
        (args.output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')

    def compile(name, source):
        obj, receipt = compile_object(args.output, name, source, compiler=compiler)
        report['objects'].append(receipt)
        save()
        return obj

    def observe(name, payload, expected, *, selected=None, output_size=320,
                scratch_size=65536, category='gate_observations', start_guard=False):
        function = gate if selected is None else selected
        prefix = args.output / name
        prefix.with_suffix('.bundle').write_bytes(payload)
        if start_guard:
            assert output_size == 320 and scratch_size == 65536
            code, answer, workspace, memory = start_guard_call(function, payload)
        else:
            code, answer, workspace, memory = gate_call_guarded(function, payload,
                output_size=output_size, scratch_size=scratch_size)
        prefix.with_suffix('.gate-output').write_bytes(answer)
        prefix.with_suffix('.gate-workspace').write_bytes(workspace)
        row = dict(name=name, expected=expected, actual=code, input_sha256=sha(payload),
            output_sha256=sha(answer), workspace_sha256=sha(workspace),
            output_bytes=output_size, workspace_bytes=scratch_size, memory=compact_memory(memory),
            mutated_provider_code_executed=False,
            refusal_output_unchanged=answer == b'\xa5' * output_size if expected else None)
        report[category].append(row)
        save()
        assert code == expected, row
        if expected:
            assert answer == b'\xa5' * output_size, row
        else:
            row['native_acceptance'] = inspect_order(raw_objects(payload), answer)
        save()
        return row, answer

    def parity(name, payload, expected, *, output_size=320, scratch_size=65536):
        current, answer = observe(name + '-32', payload, expected,
            output_size=output_size, scratch_size=scratch_size)
        old_size = 256 if output_size == 320 else 255
        prior, old_answer = observe(name + '-24', payload, expected, selected=old_gate,
            output_size=old_size, scratch_size=scratch_size, category='previous_gate_observations')
        assert answer[:old_size] == old_answer
        if expected == 0:
            assert answer[256:] == bytes(64)
        else:
            assert answer == b'\xa5' * output_size and old_answer == b'\xa5' * old_size
        report['profile_parity'].append(dict(name=name, input_sha256=sha(payload),
            code=expected, first_256_output_bytes_identical=old_size == 256,
            shared_output_bytes=old_size, shared_output_bytes_identical=True,
            success_extra_64_bytes_zero=expected == 0,
            previous_observation=prior['name'], successor_observation=current['name']))
        save()
        return current

    try:
        report['compiler_qualification'] = bootstrap.validate_compiler(args.compiler_dir)
        report['upstream'] = bootstrap.validate_upstream(args.root)
        for capacity in (16, 24, 32):
            suffix = '' if capacity == 16 else str(capacity)
            directory = args.output / f'reproduce-{capacity}'
            result = subprocess.run([sys.executable, '-I', '-S', '-B',
                str(ROOT / 'tools' / f'author_hia_view_prelink{suffix}.py'),
                '--root', str(args.root.resolve()), '--output', str(directory)],
                capture_output=True, timeout=120)
            directory.with_suffix('.stdout').write_bytes(result.stdout)
            directory.with_suffix('.stderr').write_bytes(result.stderr)
            assert result.returncode == 0, result.stderr.decode(errors='replace')
            assert (directory / 'prelink.hepta').read_bytes() == (ROOT / f'src/hia_view_prelink{suffix}.hepta').read_bytes()
        report['authoring_reproduces_three_separate_sources'] = True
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
        old_dir = args.output / 'previous-gate'
        old_dir.mkdir()
        library, old_gate, report['previous_gate'] = previous.load_gate(old_dir, args.core_compiler)
        libraries.append(library)

        chain = []
        for i in range(33):
            name = f'view_node_{i:02}'
            source = (weighted_lengths(name, VIEWS, mutate=True, effects='read,write,trap') if i == 0
                else call_module(name, f'view_node_{i - 1:02}', VIEWS, effects='read,write,trap'))
            chain.append(compile(name, source))
        for count in range(1, 33):
            orders = [list(range(count)), list(reversed(range(count)))]
            shuffled = list(range(count))
            random.Random(7183 + count).shuffle(shuffled)
            orders.append(shuffled)
            for i, order in enumerate(orders):
                payload = bundle([chain[j].read_bytes() for j in order])
                name = f'capacity-{count}-order-{i}'
                if count <= 24:
                    parity(name, payload, 0)
                else:
                    observe(name, payload, 0)
                    refused, _ = observe(name + '-old-refusal', payload, 2, selected=old_gate,
                        output_size=256, category='previous_gate_observations')
                    assert refused['workspace_sha256'] == sha(b'\x5a' * 65536)
        over_payload = bundle([p.read_bytes() for p in chain])
        over, _ = observe('capacity-33-refused', over_payload, 2)
        assert over['workspace_sha256'] == sha(b'\x5a' * 65536)
        report['capacity_refusal_precedes_workspace_writes'] = True

        # The same sealed bytes are admitted and linked; Python never emits code.
        objects = list(reversed(chain[:32]))
        linked_dir = args.output / 'chain-linked'
        linked_dir.mkdir()
        with sealed_objects(objects, [sha(p.read_bytes()) for p in objects]) as snapshot:
            observe('sealed-chain-admission', bundle(snapshot['payloads']), 0)
            observe('sealed-chain-start-guards', bundle(snapshot['payloads']), 0, start_guard=True)
            binding = observe_generic(linked_dir, snapshot['paths'], 'view_node_31',
                parameter_ffi(VIEWS), C.c_uint64, [], pass_fds=snapshot['descriptors'])
            assert [r['object_sha256'] for r in binding['bindings']] == snapshot['sha256']
            library = C.CDLL(str(linked_dir / 'view_node_31.so'))
            libraries.append(library)
            function = library.view_node_31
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
            f'  value:u64 = const() {{"value":{i}}}\n  ret(value)\n')) for i in range(33)]
        provider = compile('edge-provider', weighted_lengths('edge_provider', VIEWS, effects='read,write,trap'))
        caller = compile('edge-caller', call_module('edge_caller', 'edge_provider', VIEWS, effects='read,write,trap'))
        late = [*inert[:30], provider, caller]
        observe('late-edge-30-to-31', bundle([p.read_bytes() for p in late]), 0)
        # Exercise fan-in and fan-out at the new high indices as well as a chain.
        fork_a = compile('fork-a', call_module('fork_a', 'edge_provider', VIEWS, effects='read,write,trap'))
        fork_b = compile('fork-b', call_module('fork_b', 'edge_provider', VIEWS, effects='read,write,trap'))
        join = compile('fork-join', module('fork_join', VIEWS, 'u64',
            '  left:u64 = call(a0,a1,a2) {"function":"fork_a"}\n'
            '  right:u64 = call(a0,a1,a2) {"function":"fork_b"}\n'
            '  total:u64 = int.add.wrap(left,right)\n  ret(total)\n', effects='read,write,trap',
            imports='import fork_a(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
                    'import fork_b(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n'))
        diamond = [*inert[:28], provider, fork_a, fork_b, join]
        for i, order in enumerate((list(range(32)), list(reversed(range(32))))):
            observe(f'late-diamond-{i}', bundle([diamond[j].read_bytes() for j in order]), 0)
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
            payload = bundle([p.read_bytes() for p in [*inert[:30], wrong, caller]])
            observe('late-signature-' + name, payload, 8)
            parity('small-signature-' + name, bundle([wrong.read_bytes(), caller.read_bytes()]), 8)
            if name == 'effects':
                mismatch_payload = payload
        observe('late-duplicate-export', bundle([p.read_bytes() for p in [*inert[:30], provider, provider]]), 9)
        missing = compile('missing-caller', call_module('edge_missing_caller', 'no_such_provider', VIEWS))
        observe('late-unresolved-import', bundle([p.read_bytes() for p in [*inert[:30], provider, missing]]), 10)
        cycle_a = compile('cycle-a', call_module('cycle_a', 'cycle_b', VIEWS))
        cycle_b = compile('cycle-b', call_module('cycle_b', 'cycle_a', VIEWS))
        observe('late-cycle', bundle([p.read_bytes() for p in [*inert[:30], cycle_a, cycle_b]]), 11)
        for name, pair, code in (
                ('duplicate', [provider, provider], 9), ('unresolved', [provider, missing], 10),
                ('cycle', [cycle_a, cycle_b], 11)):
            parity('small-' + name, bundle([p.read_bytes() for p in pair]), code)

        for name, payload, expected, size, work in malformed_bundles(provider, caller):
            if name == 'too-many-objects':
                name = 'declared-17-with-two-entry-table'
            parity('previous-parser-' + name, payload, expected,
                output_size=320 if size == 256 else 319, scratch_size=work)

        raw_late = bundle([p.read_bytes() for p in late])
        start = struct.unpack_from('<Q', raw_late, 16 + 31 * 16)[0]
        sections = elf(caller.read_bytes())['sections']
        sh = start + struct.unpack_from('<Q', caller.read_bytes(), 40)[0]
        abi = start + sections['.hia.abi']['offset']
        relocation = start + sections['.rela.text']['offset']
        call_offset = struct.unpack_from('<Q', raw_late, relocation)[0]
        maximum = (1 << 64) - 1
        corruptions = (
            ('ELF-class', start + 4, 1, 1, 3), ('ELF-machine', start + 18, 0, 2, 3),
            ('section-overflow', start + 40, maximum, 8, 3),
            ('text-flags', sh + 64 + 8, 0, 8, 4), ('record-count', abi + 16, maximum, 8, 5),
            ('view-contract', abi + 32 + 312, 0, 8, 5), ('effect-bit', abi + 32 + 32, 1, 8, 5),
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
            observe('object-31-' + name, bytes(data), expected)
            if name == 'call-opcode':
                opcode_payload = bytes(data)

        # Object 31 and ABI record 1023 both occupy their last legal slots.
        dense = []
        for i, count in enumerate([128] * 7 + [5] * 24 + [8]):
            names = [f'dense_{i:02}_{j:03}' for j in range(count)]
            source = HEADER + 'exports(' + ','.join(names) + ')\n'
            source += ''.join(f'fn {name}() -> (u64) effects() entry(start)\nblock start()\n'
                f'  value:u64 = const() {{"value":{j}}}\n  ret(value)\nend\n' for j, name in enumerate(names))
            dense.append(compile(f'dense-{i:02}', source.encode()))
        dense_row, _ = observe('record-capacity-1024', bundle([p.read_bytes() for p in dense]), 0)
        assert dense_row['native_acceptance']['records'] == 1024
        tail = source.replace('exports(', 'exports(dense_extra,', 1)
        tail += 'fn dense_extra() -> (u64) effects() entry(start)\nblock start()\n  value:u64 = const() {"value":0}\n  ret(value)\nend\n'
        over_records = compile('dense-overflow', tail.encode())
        observe('record-capacity-1025-refused', bundle([p.read_bytes() for p in [*dense[:-1], over_records]]), 5)

        for output_size in (0, 255, 256, 288, 319, 321, maximum):
            row = no_touch_child(gate, input_size=maximum, output_size=output_size)
            assert row['actual'] == 1
            report['protected_no_touch'].append(dict(name=f'output-shape-{output_size}', **row))
        for workspace_size in (0, 65535, 65537, maximum):
            row = no_touch_child(gate, input_size=maximum, workspace_size=workspace_size)
            assert row['actual'] == 1
            report['protected_no_touch'].append(dict(name=f'workspace-shape-{workspace_size}', **row))
        for input_size in (0, 15, 31, 16777217, maximum):
            row = no_touch_child(gate, input_size=input_size)
            assert row['actual'] == 2
            report['protected_no_touch'].append(dict(name=f'input-length-{input_size}', **row))
        for name, header in (
                ('bad-magic', bytes(32)),
                ('zero-count', b'HIALVS01' + bytes(24)),
                ('count-33', b'HIALVS01' + struct.pack('<Q', 33) + bytes(16)),
                ('count-overflow', b'HIALVS01' + struct.pack('<Q', maximum) + bytes(16)),
                ('truncated-count-32-table', b'HIALVS01' + struct.pack('<Q', 32) + bytes(16))):
            row = no_touch_child(gate, input_size=32, header=header)
            assert row['actual'] == 2
            report['protected_no_touch'].append(dict(name=name, **row))
        save()

        permutation = list(range(32))
        random.Random(7207).shuffle(permutation)
        valid_control = bundle([chain[i].read_bytes() for i in permutation])
        over_inert_control = bundle([p.read_bytes() for p in inert])
        _, baseline_output = observe('control-valid-baseline', valid_control, 0)
        capacity_baseline, _ = observe('control-capacity-33-baseline', over_inert_control, 2)
        assert capacity_baseline['workspace_sha256'] == sha(b'\x5a' * 65536)
        code, answer, workspace, memory, process = isolated_gate_call(gate, valid_control)
        assert process['exit_code'] == 0 and code == 0 and not process['timed_out']
        assert answer == baseline_output
        assert all(row['canaries_unchanged'] for row in memory.values())
        baseline_dir = args.output / 'control-baseline-child'
        baseline_dir.mkdir()
        (baseline_dir / 'output.bin').write_bytes(answer)
        (baseline_dir / 'workspace.bin').write_bytes(workspace)
        report['native_control_harness'] = dict(actual=code, child=process,
            input_sha256=sha(valid_control), output_sha256=sha(answer),
            workspace_sha256=sha(workspace), memory=memory,
            same_output_as_direct_production_gate=True)
        layout_controls = {'overlapping-record-pool', 'short-dependency-stride',
                           'overlapping-finished', 'overlapping-order'}
        for control in author.CONTROLS:
            directory = args.output / ('control-' + control)
            result = subprocess.run([sys.executable, '-I', '-S', '-B',
                str(ROOT / 'tools/author_hia_view_prelink32.py'), '--root', str(args.root.resolve()),
                '--output', str(directory), '--control', control], capture_output=True, timeout=120)
            directory.with_suffix('.stdout').write_bytes(result.stdout)
            directory.with_suffix('.stderr').write_bytes(result.stderr)
            assert result.returncode == 0, result.stderr.decode(errors='replace')
            native_dir = directory / 'native'
            native_dir.mkdir()
            library, broken, receipt = raw_load_gate(native_dir, directory / 'prelink.hepta', args.core_compiler)
            libraries.append(library)
            payload = (mismatch_payload if control == 'skip-signature' else
                opcode_payload if control == 'wrong-call-opcode' else
                over_inert_control if control == 'over-capacity-bound' else valid_control)
            code, answer, workspace, memory, process = isolated_gate_call(broken, payload)
            directory.joinpath('bundle.bin').write_bytes(payload)
            directory.joinpath('output.bin').write_bytes(answer)
            directory.joinpath('workspace.bin').write_bytes(workspace)
            directory.joinpath('child.json').write_text(json.dumps(process, indent=2, sort_keys=True) + '\n')
            assert not process['timed_out'] and 'python_error' not in process, process
            reason = None
            if control in ('skip-signature', 'wrong-call-opcode'):
                detected = process['exit_code'] == 0 and code == 0
                reason = 'normal_return_accepts_structurally_invalid_input'
            elif control == 'over-capacity-bound':
                # With a 32-wide matrix, object 32 overlaps finished flags and
                # is eventually refused as a false self-cycle.  This is not
                # an admitted 33-object graph: it violates the required early
                # code-2 refusal and its untouched-workspace contract.
                detected = (process['exit_code'] == 0 and code == 11 and
                    workspace != b'\x5a' * 65536 and answer == b'\xa5' * 320)
                reason = 'normal_return_11_and_mutated_workspace_instead_of_early_2'
            elif process['signal'] is not None:
                # A deliberately overlapping HIA workspace can reach its
                # checked-access trap.  The valid gate already admitted these
                # exact bytes; preserve the actual signal and shared roots.
                detected = control in layout_controls and process['signal'] in (signal.SIGILL, signal.SIGSEGV)
                reason = 'isolated_native_layout_fault'
            elif control in ('original-capacity', 'original-output-shape'):
                detected = process['exit_code'] == 0 and code == (2 if control == 'original-capacity' else 1)
                reason = 'normal_return_rejects_valid_input'
            elif code != 0:
                detected = control in layout_controls and process['exit_code'] == 0
                reason = 'normal_return_rejects_valid_input'
            elif not all(row['canaries_unchanged'] for row in memory.values()):
                detected = True
                reason = 'guarded_canary_corruption'
            else:
                try:
                    inspect_order(raw_objects(payload), answer)
                    detected = False
                except AssertionError:
                    detected = True
                reason = 'incorrect_order_or_output_padding'
            row = dict(name=control, actual=code, detected=detected, native_gate=receipt,
                child=process, detection_kind=reason,
                production_expected_code=(8 if control == 'skip-signature' else
                    7 if control == 'wrong-call-opcode' else 2 if control == 'over-capacity-bound' else 0),
                source_authored_as_hia=True, machine_code_patched=False,
                incorrect_provider_code_executed=False, input_sha256=sha(payload),
                output_sha256=sha(answer), workspace_sha256=sha(workspace), memory=compact_memory(memory))
            report['native_gate_controls'].append(row)
            save()
            assert detected, row

        for i, (path, payload) in enumerate(external):
            count = struct.unpack_from('<Q', payload, 8)[0]
            assert 1 <= count <= 32
            if count <= 24:
                row = parity(f'external-{i}', payload, 0)
            else:
                old, _ = observe(f'external-{i}-old-refusal', payload, 2, selected=old_gate,
                    output_size=256, category='previous_gate_observations')
                assert old['workspace_sha256'] == sha(b'\x5a' * 65536)
                row, _ = observe(f'external-{i}-32', payload, 0)
            report['external_regressions'].append(dict(source_bundle=str(path),
                input_sha256=sha(payload), object_count=count, observation=row['name']))
            assert path.read_bytes() == payload
        assert {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)} == frozen
        assert bootstrap.validate_upstream(args.root) == report['upstream']
        assert profile.load_lock() == lock
        assert sha(compiler.read_bytes()) == bootstrap.load_lock()['compiler_sha256']
        assert sha(args.core_compiler.read_bytes()) == lock['compiler_sha256']
        report.update(status='PASS', source_and_compilers_reread_unchanged=True,
            original_16_and_24_object_gates_and_locks_unchanged=True,
            all_refusals_preserve_entire_output=True,
            production_guarded_inputs_and_buffer_canaries_unchanged=True,
            control_guarded_canaries_unchanged=all(memory['canaries_unchanged']
                for row in report['native_gate_controls'] for memory in row['memory'].values()))
        print(json.dumps(dict(status='PASS', admissions=len(report['gate_observations']),
            profile_parity=len(report['profile_parity']), protected_no_touch=len(report['protected_no_touch']),
            controls=len(report['native_gate_controls']), native_calls=len(report['actual_calls']),
            external_regressions=len(report['external_regressions'])), sort_keys=True))
    except Exception as error:
        report['error'] = repr(error)
        raise
    finally:
        save()


if __name__ == '__main__':
    main()
