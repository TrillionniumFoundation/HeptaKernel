#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare complete frame/owner roots with a linked HIA export.

Without --native-report this executes the supplied-value model only. Native counts
increase exclusively after actual calls return from the compiled export.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
U64 = (1 << 64) - 1
SHAPES = (160, 64, 112)
EINVAL, EIO, ENOSYS = (1 << 64) - 22, (1 << 64) - 5, (1 << 64) - 38
EXPORT = 'native_fs_umask_frame_v1'
spec = importlib.util.spec_from_file_location('umask_frame_owner_model', ROOT / 'tests/fs_umask_owner_v1_reference.py')
owner_model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner_model)

def word(data, at):
    return struct.unpack_from('<Q', data, at)[0]

def put(data, at, value):
    struct.pack_into('<Q', data, at, value)

def initial(mask=0o022, revision=1):
    raw = bytearray((i * 29 + 7) % 256 for i in range(160))
    for at, value in {112: 95, 72: 0o077, 128: 67, 152: 59, 120: 0x40000100,
                      144: 0x40007ff0, 136: 0x202, 96: 0x40000100, 32: 0x202}.items():
        put(raw, at, value)
    owner = bytearray(struct.pack('<6Q', owner_model.OWNER_MAGIC, 1, 17, 3, revision, mask)
                      + bytes(range(0x30, 0x40)))
    context = bytearray(struct.pack('<4Q', 1, 17, 3, revision) + bytes([0xa7]) * 80)
    return tuple(bytes(x) for x in (raw, owner, context))

def reference(raw, owner, context, lengths=SHAPES):
    inputs = tuple(bytes(x) for x in (raw, owner, context))
    def refused(status):
        return status, inputs
    if tuple(lengths) != SHAPES:
        return refused(EINVAL)
    if tuple(map(len, inputs)) != SHAPES:
        raise ValueError('complete admitted model roots required')
    if word(context, 0) != 1:
        return refused(EINVAL)
    ip, sp, flags = word(raw, 120), word(raw, 144), word(raw, 136)
    if (word(raw, 128) != 67 or word(raw, 152) != 59
            or not 4096 <= ip < 1 << 47 or not 4096 <= sp < 1 << 47
            or flags & 514 != 514 or flags & ~2428887
            or word(raw, 96) != ip or word(raw, 32) != flags):
        return refused(EIO)
    if word(raw, 112) & 0xffffffff != 95:
        return refused(ENOSYS)
    request = struct.pack('<8Q', 1, 95, word(context, 8), word(context, 16),
                          word(context, 24), word(raw, 72), 0, 0)
    result = owner_model.reference(request, owner, context[96:112])
    after_context = bytearray(context)
    after_context[32:96] = request
    after_context[96:112] = result['output_after']
    after_raw = bytearray(raw)
    if result['private_status_u64'] == 0:
        put(after_context, 24, result['resulting_private_revision_u64'])
        put(after_raw, 112, result['linux_old_mask_u64'])
    return result['private_status_u64'], (bytes(after_raw), result['owner_after'], bytes(after_context))

def cases():
    yield 'valid', initial(), SHAPES
    for mask in (0, 1, 0o022, 0o077, 0o777, 0o1000, 0xffff, 0x7fffffff,
                 0x80000000, 0xffffffff, 1 << 32, (1 << 32) + 7, 1 << 63, U64):
        for old in (0, 0o022, 0o777):
            roots = list(initial(old)); raw = bytearray(roots[0]); put(raw, 72, mask)
            roots[0] = bytes(raw)
            yield f'mask-{old}-{mask}', tuple(roots), SHAPES
    for number in (0, 94, 96, (1 << 30) + 95, (1 << 31) + 95, U64,
                   (1 << 32) + 95, (0xffffffff << 32) + 95):
        roots = list(initial()); raw = bytearray(roots[0]); put(raw, 112, number); roots[0] = bytes(raw)
        yield f'number-{number}', tuple(roots), SHAPES
    for flags in (0, 2, 512, 0x3202, 0x202, 0x246):
        roots = list(initial()); raw = bytearray(roots[0])
        put(raw, 136, flags); put(raw, 32, flags); roots[0] = bytes(raw)
        yield f'coherent-flags-{flags}', tuple(roots), SHAPES
    for ip in (0, 4095, 4096, (1 << 47) - 1, 1 << 47, U64):
        roots = list(initial()); raw = bytearray(roots[0])
        put(raw, 120, ip); put(raw, 96, ip); roots[0] = bytes(raw)
        yield f'coherent-ip-{ip}', tuple(roots), SHAPES
    for root_i, extent in enumerate(SHAPES):
        for bad in (0, 1, extent - 1, extent + 1, 1 << 32, U64):
            lengths = list(SHAPES); lengths[root_i] = bad
            yield f'shape-{root_i}-{bad}', initial(), tuple(lengths)
    edits = [(0, 128, 0), (0, 128, 0x33), (0, 152, 0), (0, 152, 0x2b),
             (0, 120, 4095), (0, 120, 1 << 47), (0, 144, 4095), (0, 144, 1 << 47),
             (0, 136, 2), (0, 136, 512), (0, 136, 0x3202),
             (0, 96, 0x40000101), (0, 32, 0x246), (2, 0, 0), (2, 0, 2)]
    edits += [(1, at, value) for at, value in ((0, 0), (8, 2), (16, 0), (24, 0), (32, 0), (40, 512))]
    edits += [(2, at, value) for at, value in ((8, 18), (16, 4), (24, 2), (8, 1 << 63), (24, U64))]
    for i, (root_i, at, value) in enumerate(edits):
        roots = list(initial()); changed = bytearray(roots[root_i]); put(changed, at, value); roots[root_i] = bytes(changed)
        yield f'invalid-{i}', tuple(roots), SHAPES
    for mask in (0o022, 0o077):
        roots = list(initial(revision=U64)); raw = bytearray(roots[0]); put(raw, 72, mask); roots[0] = bytes(raw)
        yield f'exhausted-{mask}', tuple(roots), SHAPES
    for at in range(160):
        if at in range(112, 160) or at in range(72, 80) or at in range(96, 104) or at in range(32, 40):
            continue
        roots = list(initial()); raw = bytearray(roots[0]); raw[at] ^= 0x5a; roots[0] = bytes(raw)
        yield f'preserved-register-byte-{at}', tuple(roots), SHAPES

class Native:
    GUARD = bytes([0x6d]) * 64
    def __init__(self, library):
        self.library = ctypes.CDLL(str(Path(library).resolve()))
        self.fn = getattr(self.library, EXPORT)
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.fn.restype = ctypes.c_uint64
        self.calls = 0
    def allocate(self, roots):
        return [ctypes.create_string_buffer(self.GUARD + raw + self.GUARD, len(raw) + 128) for raw in roots]
    def invoke(self, buffers, lengths=SHAPES):
        args = []
        for buf, length in zip(buffers, lengths):
            args.extend((ctypes.addressof(buf) + 64, length))
        status = int(self.fn(*args)); self.calls += 1
        result = []
        for buf, size in zip(buffers, SHAPES):
            value = buf.raw
            assert value[:64] == self.GUARD and value[64 + size:] == self.GUARD, 'root canary changed'
            result.append(value[64:64 + size])
        return status, tuple(result)
    def call(self, roots, lengths):
        return self.invoke(self.allocate(roots), lengths)

def campaign(native=None):
    rows = []
    for name, roots, lengths in cases():
        expected = reference(*roots, lengths=lengths)
        status = 0
        if name.startswith('shape-'):
            status = EINVAL
        elif name.startswith('number-'):
            status = 0 if int(name.split('-')[1]) & 0xffffffff == 95 else ENOSYS
        elif name.startswith('coherent-flags-'):
            status = 0 if int(name.rsplit('-', 1)[1]) in (0x202, 0x246) else EIO
        elif name.startswith('coherent-ip-'):
            status = 0 if int(name.rsplit('-', 1)[1]) in (4096, (1 << 47) - 1) else EIO
        elif name.startswith('invalid-'):
            index = int(name.split('-')[1])
            status = EINVAL if index in (13, 14) else (owner_model.PRIVATE_EAGAIN if index >= 21 else EIO)
        elif name.startswith('exhausted-') and int(name.split('-')[1]) != 0o022:
            status = owner_model.PRIVATE_EOVERFLOW
        assert expected[0] == status, (name, expected[0], status)
        actual = expected if native is None else native.call(roots, lengths)
        assert actual == expected, name
        if actual[0] != 0:
            assert actual[1][0] == roots[0] and actual[1][1] == roots[1], name + ': refusal mutation'
            assert actual[1][2][:32] == roots[2][:32], name + ': binding mutation'
        else:
            assert actual[1][0][:112] == roots[0][:112] and actual[1][0][120:] == roots[0][120:]
            assert actual[1][1][:32] == roots[1][:32] and actual[1][1][48:] == roots[1][48:]
        rows.append({'name': name, 'lengths': list(lengths), 'status': actual[0],
                     'before': [x.hex() for x in roots], 'after': [x.hex() for x in actual[1]]})
    retained = []
    roots = initial()
    buffers = native.allocate(roots) if native else None
    for index, mask in enumerate((0o077, 0o077, 0, U64, 0o022, 1 << 32, 0o007)):
        raw = bytearray(roots[0]); put(raw, 112, 95); put(raw, 72, mask)
        roots = (bytes(raw), roots[1], roots[2])
        expected = reference(*roots)
        if native:
            ctypes.memmove(ctypes.addressof(buffers[0]) + 64, roots[0], 160)
            actual = native.invoke(buffers)
        else:
            actual = expected
        assert actual == expected and actual[0] == 0
        retained.append({'step': index, 'before': [x.hex() for x in roots],
                         'status': actual[0], 'after': [x.hex() for x in actual[1]]})
        roots = actual[1]
    return rows, retained

def verify_build(report):
    sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
    import fs_umask_frame_v1_build_support as builder
    assert report['schema'] == builder.SCHEMA and report['status'] == 'COMPILED'
    assert set(report['modules']) == set(builder.variants((ROOT / builder.author.SOURCE).read_bytes()))
    assert set(report['source_inputs']) == {str(p.relative_to(ROOT)) for p in builder.source_paths()}
    for relative, row in report['source_inputs'].items():
        assert builder.identity(ROOT / relative) == row
        assert builder.sha((Path(report['output']) / 'inputs' / relative).read_bytes()) == row['sha256']
    for row in report['compilers'].values():
        assert builder.identity(row['path']) == row
    core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
    assert report['compilers']['core']['sha256'] == core_lock['compiler_sha256']
    assert report['compiler_qualification'] == builder.prior.disjoint.validate_compiler(
        Path(report['compilers']['disjoint']['path']).parent)
    for variant, frame in builder.variants((ROOT / builder.author.SOURCE).read_bytes()).items():
        module = report['modules'][variant]
        library = module['library']['path']
        assert builder.identity(library) == module['library']
        assert module['library']['sha256'] == module['graph']['linked']['shared_sha256']
        sources = {'frame': frame, 'owner': (ROOT / builder.author.PROVIDER).read_bytes()}
        assert module['text_bindings'] == builder.text_bindings(module['objects'], sources, library)
        assert module['stack'] == builder.measure_stack(library)
        gate = module['graph']['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['code']) == (2, 3, 1, 0)
        assert gate['admitted_object_sha256'] == [module['objects'][r]['object_sha256'] for r in builder.SOURCES]
        for name, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'),
                            ('gate-workspace.bin', 'workspace_sha256')):
            row = module['gate_files'][name]
            assert builder.identity(row['path']) == row and row['sha256'] == gate[field]
        for row in module['compile_files'].values():
            assert builder.identity(row['path']) == row
    return report

def compiled_controls(build):
    results = []
    for name, module in build['modules'].items():
        if name == 'correct':
            continue
        native = Native(module['library']['path']); caught = None
        for case_name, roots, lengths in cases():
            expected = reference(*roots, lengths=lengths)
            actual = native.call(roots, lengths)
            if actual != expected:
                caught = {'case': case_name, 'expected_status': expected[0], 'actual_status': actual[0],
                          'before': [x.hex() for x in roots], 'observed': [x.hex() for x in actual[1]],
                          'expected': [x.hex() for x in expected[1]]}
                break
        assert caught is not None, 'compiled frame control survived: ' + name
        results.append({'name': name, 'library_sha256': module['library']['sha256'],
                        'actual_calls': native.calls, 'witness': caught})
    return results

def main():
    if sys.flags.optimize:
        raise SystemExit('assertions must be enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    contract = json.loads((ROOT / 'compatibility/native-fs-umask-frame-v1-abi.json').read_text())
    assert hashlib.sha256((ROOT / contract['source']).read_bytes()).hexdigest() == contract['source_sha256']
    build = verify_build(json.loads(args.native_report.read_text())) if args.native_report else None
    library = build['modules']['correct']['library']['path'] if build else None
    native = Native(library) if library else None
    rows, retained = campaign(native)
    controls = compiled_controls(build) if build else []
    report = {'schema': 'heptakernel.fs-umask-frame-v1.execution.v1', 'status': 'PASS',
              'mode': 'native' if native else 'model-only', 'source_sha256': contract['source_sha256'],
              'case_count': len(rows), 'retained_calls': len(retained),
              'actual_native_calls': native.calls if native else 0,
              'actual_guest_executions': 0, 'default_runtime_integrated': False,
              'actual_control_calls': sum(row['actual_calls'] for row in controls),
              'full_linux_acceptance': 'HOLD', 'cases': rows, 'retained': retained, 'controls': controls}
    if library:
        report['library_sha256'] = hashlib.sha256(Path(library).read_bytes()).hexdigest()
    if args.native_report:
        report['build_report_sha256'] = hashlib.sha256(args.native_report.read_bytes()).hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k not in ('cases', 'retained', 'controls')}))

if __name__ == '__main__':
    main()
