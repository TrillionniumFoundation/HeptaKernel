#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native immutable saved128 + namespace96 construction, guarded at all edges."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import mmap
from pathlib import Path
import random
import resource
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from hia_link_scalar_support import elf, load_gate, sha
from hia_link_views_support import abi_records, bundle, gate_call_guarded, linked
from test_hia_link_scalar import compile_object
import bootstrap_hia_link_views as bootstrap

SOURCE = 'src/x86_vfs_open_packet.hepta'
SYMBOL = 'native_vfs_open_packet'
PARAMETERS = ['readbuf', 'readbuf', 'mutbuf']
SHAPES = (128, 96, 224)


def dependencies():
    names = {SOURCE, 'src/hia_view_prelink.hepta',
             'tests/test_x86_vfs_open_packet.py', 'tests/hia_link_views_support.py',
             'tests/hia_link_scalar_support.py', 'tests/test_hia_link_scalar.py',
             'tools/bootstrap_hia_link_views.py', 'tools/bootstrap_hia_kernel.py',
             'tools/bootstrap_hia_link_scalar.py', 'tools/bootstrap_hia.py',
             'compatibility/hia-toolchain-lock.json',
             'compatibility/hia-link-views-toolchain-lock.json',
             'compatibility/hia-link-scalar-toolchain-lock.json',
             'compatibility/hia-kernel-toolchain-lock.json'}
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def identities(args):
    paths = {'core_compiler': args.compiler.resolve(),
             'views_compiler': (args.views_compiler_dir / 'compiler-rebuilt-2').resolve(),
             'python': Path(sys.executable).resolve()}
    for name in ('ld', 'nm', 'readelf', 'objdump'):
        located = shutil.which(name)
        assert located, name
        paths[name] = Path(located).resolve()
    return {name: {'path': str(path), 'sha256': sha(path.read_bytes())}
            for name, path in paths.items()}


def build_packet(args, directory, name, source, gate, *, symbol=SYMBOL):
    """Admit one compiler-owned object before either host or guest linking."""
    directory.mkdir(parents=True, exist_ok=True)
    compiler = args.views_compiler_dir.resolve() / 'compiler-rebuilt-2'
    obj, receipt = compile_object(directory, name, source, compiler=compiler)
    second = subprocess.run([str(compiler)], input=source, env={'PATH': ''},
                            capture_output=True, timeout=30)
    (directory / (name + '-repeat.stderr')).write_bytes(second.stderr)
    assert second.returncode == 0 and not second.stderr and second.stdout == obj.read_bytes()
    raw = obj.read_bytes()
    assert not subprocess.check_output(['nm', '-u', str(obj)]).strip()
    parsed = elf(raw)
    assert parsed['sections']['.rela.text']['size'] == 0
    records = abi_records(obj)
    assert len(records) == 1 and records[0] == dict(
        kind=2, name=symbol, parameters=[6, 6, 7], result=3, effects=14,
        register_words=6, symbol=records[0]['symbol'], calls=0, contract=1)
    envelope = bundle([raw]); (directory / (name + '.bundle')).write_bytes(envelope)
    code, output, scratch, memory = gate_call_guarded(gate, envelope)
    assert code == 0 and output[:8] == b'HIALVO01'
    assert struct.unpack_from('<3Q', output, 8) == (1, 1, 0)
    (directory / (name + '-gate-output.bin')).write_bytes(output)
    text = parsed['sections']['.text']
    meta = dict(object=str(obj.resolve()), source_sha256=sha(source),
                object_sha256=sha(raw), native_text_sha256=sha(text['data']),
                native_text_size=text['size'], symbol=symbol,
                entry_offset=parsed['symbols'][symbol]['value'] - text['address'],
                compiler_sha256=sha(compiler.read_bytes()),
                empty_path_identical_compiles=2, compile_receipt=receipt,
                abi=records[0], native_prelink=dict(code=code,
                    envelope_sha256=sha(envelope), output_sha256=sha(output),
                    scratch_sha256=sha(scratch), memory=memory))
    return obj, meta


def mutations(source):
    """Independent normally returning source defects; no executable byte edits."""
    def replace(old, new):
        assert source.count(old) == 1, old
        return source.replace(old, new)
    entry = b'block done(done_packet:mutbuf)\n'
    def corrupt(index, operator, value):
        body = (f'  defect_index:usize = const() {{"value":{index}}}\n'
                '  defect_old:u8 = buffer.load(done_packet,defect_index)\n'
                f'  defect_mask:u8 = const() {{"value":{value}}}\n'
                f'  defect_new:u8 = bit.{operator}(defect_old,defect_mask)\n'
                '  _ = buffer.store(done_packet,defect_index,defect_new)\n').encode()
        return replace(entry, entry + body)
    return {
        'omit-saved': replace(b'  _ = buffer.copy(copy_saved_packet,copy_saved_source,copy_saved_count)\n', b''),
        'short-saved': replace(b'copy_saved_count:usize = const() {"value":128}', b'copy_saved_count:usize = const() {"value":127}'),
        'short-namespace': replace(b'namespace_loop_count:usize = const() {"value":96}', b'namespace_loop_count:usize = const() {"value":95}'),
        'shift-namespace': replace(b'namespace_byte_prefix:usize = const() {"value":128}', b'namespace_byte_prefix:usize = const() {"value":127}'),
        'skip-saved-shape': replace(b'compare.eq(start_saved_size,start_saved_want)', b'compare.eq(start_saved_want,start_saved_want)'),
        'skip-namespace-shape': replace(b'compare.eq(start_namespace_size,start_namespace_want)', b'compare.eq(start_namespace_want,start_namespace_want)'),
        'skip-packet-shape': replace(b'compare.eq(start_packet_size,start_packet_want)', b'compare.eq(start_packet_want,start_packet_want)'),
        'clear-saved-append': corrupt(41, 'and', 251),
        'corrupt-namespace-tail': corrupt(223, 'xor', 1),
    }


def vectors():
    rng = random.Random(0x5041434B4554)
    for i in range(128):
        saved = bytes(rng.randrange(256) for _ in range(128))
        namespace = bytes(rng.randrange(256) for _ in range(96))
        packet = bytes(rng.randrange(256) for _ in range(224))
        yield 'random-' + str(i), (saved, namespace, packet)
    for fill in (0, 255, 0x55, 0xAA):
        yield 'uniform-' + str(fill), (bytes([fill]) * 128, bytes([fill ^ 255]) * 96, bytes([fill ^ 0x69]) * 224)
    for slot, wanted in enumerate(SHAPES):
        for length in (0, 1, wanted - 1, wanted + 1, wanted * 2):
            parts = [bytes(range(128)), bytes(range(96)), bytes([0xA5]) * 224]
            parts[slot] = bytes((j * 17 + slot) & 255 for j in range(length))
            yield f'shape-{slot}-{length}', tuple(parts)


class Mapping:
    """Observe the entire accessible page between two PROT_NONE pages."""
    def __init__(self, payload, *, readonly, start, salt):
        self.length = len(payload)
        assert self.length < mmap.PAGESIZE
        self.page = mmap.PAGESIZE
        self.mapping = mmap.mmap(-1, self.page * 3, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.base = C.addressof(C.c_ubyte.from_buffer(self.mapping))
        self.offset = 0 if start else self.page - self.length
        self.mapping[self.page:2 * self.page] = bytes([salt]) * self.page
        self.mapping[self.page + self.offset:self.page + self.offset + self.length] = payload
        self.original = self.mapping[self.page:2 * self.page]
        self.address = self.base + self.page + self.offset
        self.system = C.CDLL(None, use_errno=True)
        self.system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.system.mprotect.restype = C.c_int
        assert self.system.mprotect(self.base, self.page, 0) == 0
        assert self.system.mprotect(self.base + 2 * self.page, self.page, 0) == 0
        if readonly:
            assert self.system.mprotect(self.base + self.page, self.page, mmap.PROT_READ) == 0

    def bytes(self):
        return C.string_at(self.address, self.length) if self.length else b''

    def check(self, expected):
        full = bytearray(self.original)
        full[self.offset:self.offset + self.length] = expected
        observed = self.mapping[self.page:2 * self.page]
        assert observed == bytes(full)
        return sha(observed)

    def close(self):
        assert self.system.mprotect(self.base, self.page * 3, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        self.mapping.close()


def load_function(path):
    library = C.CDLL(str(Path(path).resolve()))
    function = getattr(library, SYMBOL)
    function.argtypes = [C.c_void_p, C.c_uint64] * 3
    function.restype = C.c_uint32
    function._library = library
    return function


def guarded_call(function, parts, *, start=False, readonly_rejection=True):
    valid = tuple(map(len, parts)) == SHAPES
    expected = parts[0] + parts[1] if valid else parts[2]
    views = [Mapping(value, readonly=i < 2 or (readonly_rejection and not valid),
                     start=start, salt=0xA1 + i * 13) for i, value in enumerate(parts)]
    try:
        actual = function(*(part for view in views for part in (view.address, view.length)))
        output = views[2].bytes()
        mappings = [views[0].check(parts[0]), views[1].check(parts[1]), views[2].check(output)]
        return actual, output, dict(inputs_unchanged=True, canaries_unchanged=True,
            complete_accessible_pages_sha256=mappings, inputs_physically_read_only=True,
            output_physically_read_only=readonly_rejection and not valid,
            exact_boundary='start' if start else 'end', expected_status=0 if valid else 1,
            expected_packet_sha256=sha(expected), observed_packet_sha256=sha(output))
    finally:
        for view in views:
            view.close()


def guard_worker(library, output):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    function = load_function(library)
    output = Path(output)
    records, accepted, refused = [], 0, 0
    for start in (False, True):
        for name, parts in vectors():
            value, packet, receipt = guarded_call(function, parts, start=start)
            expected = (0, parts[0] + parts[1]) if tuple(map(len, parts)) == SHAPES else (1, parts[2])
            assert (value, packet) == expected, name
            accepted += int(value == 0); refused += int(value == 1)
            records.append(dict(name=name, saved=parts[0].hex(), namespace=parts[1].hex(),
                                packet_before=parts[2].hex(), packet_after=packet.hex(),
                                status=value, **receipt))
    # Two immutable arguments may overlap; only the mutable packet must be
    # separate. At offset 32 both input logical ends reach the guard page.
    aliases = []
    for offset in (0, 16, 32):
        data = bytes((i * 37 + 11) & 255 for i in range(128))
        source = Mapping(data, readonly=True, start=False, salt=0x91)
        destination = Mapping(b'\x6D' * 224, readonly=False, start=False, salt=0x73)
        try:
            result = function(source.address, 128, source.address + offset, 96,
                              destination.address, 224)
            wanted = data + data[offset:offset + 96]
            assert result == 0 and destination.bytes() == wanted
            aliases.append(dict(namespace_offset=offset, result=result,
                saved=data.hex(), namespace=data[offset:offset + 96].hex(),
                packet=wanted.hex(), immutable_source_page_sha256=source.check(data),
                destination_page_sha256=destination.check(wanted),
                shared_read_only_mapping=True, separate_mutable_destination=True))
        finally:
            source.close(); destination.close()
    # Incorrect shapes must be refused before dereferencing any declared view.
    dead = [Mapping(b'', readonly=True, start=False, salt=0xD0 + i) for i in range(3)]
    inaccessible = []
    try:
        for index in range(3):
            for length in (0, SHAPES[index] - 1, SHAPES[index] + 1, (1 << 64) - 1):
                lengths = list(SHAPES); lengths[index] = length
                result = function(*(part for view, n in zip(dead, lengths) for part in (view.address, n)))
                assert result == 1
                inaccessible.append(dict(lengths=lengths, result=result, all_addresses_inaccessible=True))
    finally:
        for view in dead:
            view.close()
    output.write_text(json.dumps(dict(records=records, shared_read_aliases=aliases,
                                      inaccessible=inaccessible), sort_keys=True) + '\n')
    return dict(calls=len(records), accepted=accepted, refused=refused,
                shared_read_alias_calls=len(aliases),
                inaccessible_shape_calls=len(inaccessible), exact_start_and_end_guarded=True,
                complete_original_observations=str(output), observations_sha256=sha(output.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--guard-worker', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guard_worker(args.guard_worker, args.output), sort_keys=True)); return
    if not args.compiler or not args.views_compiler_dir:
        parser.error('--compiler and --views-compiler-dir are required')
    args.output = args.output.resolve(); args.output.mkdir(parents=True, exist_ok=False)
    args.compiler = args.compiler.resolve(); args.views_compiler_dir = args.views_compiler_dir.resolve()
    inputs, tools = dependencies(), identities(args)
    for name in inputs:
        target = args.output / 'inputs' / name
        target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes((ROOT / name).read_bytes())
    report = dict(schema='heptakernel.native-vfs-open-packet.v1', status='FAIL', inputs=inputs,
                  tools=tools, full_linux_acceptance='HOLD', general_ownership_proof=False,
                  requires_valid_views_and_disjoint_mutable_packet=True, controls={})
    try:
        report['views_toolchain'] = bootstrap.validate_compiler(args.views_compiler_dir)
        gate_library, gate, report['native_prelink'] = load_gate(args.output, ROOT / 'src/hia_view_prelink.hepta', args.compiler)
        source = (ROOT / SOURCE).read_bytes()
        obj, meta = build_packet(args, args.output, 'packet', source, gate)
        report['subject'] = meta
        library, function, report['link'] = linked(args.output / 'linked', [obj], SYMBOL, PARAMETERS, C.c_uint32)
        shared = args.output / 'linked' / (SYMBOL + '.so')
        command = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                   '--guard-worker', str(shared), '--output', str(args.output / 'guard-observations.json')]
        process = subprocess.run(command, capture_output=True, text=True, timeout=60)
        (args.output / 'guards.stdout').write_text(process.stdout)
        (args.output / 'guards.stderr').write_text(process.stderr)
        report['guard_process'] = dict(command=command, returncode=process.returncode)
        assert process.returncode == 0 and not process.stderr, (process.returncode, process.stderr)
        report['guards'] = json.loads(process.stdout)
        for name, changed in mutations(source).items():
            mutant, record = build_packet(args, args.output, name, changed, gate)
            assert record['native_text_sha256'] != meta['native_text_sha256'], name
            owner, bad, link_receipt = linked(args.output / (name + '-linked'), [mutant], SYMBOL, PARAMETERS, C.c_uint32)
            saved = bytearray(range(128)); saved[41] = 4
            parts = [bytes(saved), bytes(range(96)), b'\xA5' * 224]
            if name.startswith('skip-') and name.endswith('-shape'):
                index = {'skip-saved-shape': 0, 'skip-namespace-shape': 1, 'skip-packet-shape': 2}[name]
                parts[index] += b'\x19'
            value, packet, observation = guarded_call(bad, parts, readonly_rejection=False)
            expected = (0, parts[0] + parts[1]) if tuple(map(len, parts)) == SHAPES else (1, parts[2])
            assert (value, packet) != expected, name
            assert value == 0, (name, value)
            report['controls'][name] = dict(status='DETECTED', normally_returned=True,
                subject=record, link=link_receipt, inputs=[p.hex() for p in parts],
                actual_status=value, actual_packet=packet.hex(), expected_status=expected[0],
                expected_packet=expected[1].hex(), observation=observation)
        assert inputs == dependencies() and tools == identities(args)
        assert report['views_toolchain'] == bootstrap.validate_compiler(args.views_compiler_dir)
        report.update(status='PASS', all_inputs_and_tools_reread=True)
    except BaseException as error:
        report['failure'] = dict(type=type(error).__name__, detail=str(error)); raise
    finally:
        (args.output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], guarded_calls=report['guards']['calls'],
                         inaccessible_shape_calls=report['guards']['inaccessible_shape_calls'],
                         detected_controls=len(report['controls'])), sort_keys=True))


if __name__ == '__main__':
    main()
