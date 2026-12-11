#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent expected roots and unchanged native providers for ext2 import."""
from __future__ import annotations
import ctypes as C
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bootstrap_hia_link_views as views
import bootstrap_hia_link_subviews as subviews
from hia_link_scalar_support import elf
from test_guest_open_seek_native import Model
from test_guest_open_native import namespace, words
import ext2_fixture_support as fixture

MASK = (1 << 64) - 1
STATE_BYTES, CANONICAL_BYTES = 9024, 8992
PIN_MAGIC = 3544385981132393288
USER_BASE, USER_BYTES = 0x600000, 4096
PROVIDERS = {
    'open': ('src/x86_vfs_open_syscalls.hepta', 'vfs_open_syscalls'),
    'read': ('src/x86_vfs_exec_io_syscalls.hepta', 'vfs_exec_io_syscalls'),
    'pread': ('src/x86_vfs_exec_pio_syscalls.hepta', 'vfs_exec_pio_syscalls'),
    'lifecycle': ('src/x86_vfs_lifecycle_syscalls.hepta', 'vfs_lifecycle_syscalls'),
    'scalar': ('src/x86_vfs_scalar_syscalls.hepta', 'vfs_scalar_syscalls'),
}

def signed(value):
    return C.c_int64(value).value

def ext2_query(path):
    path = path.encode() if isinstance(path, str) else path
    return words(1, 0, 0, len(path)) + path

def import_request(first, second):
    one, two = ext2_query(first), ext2_query(second)
    return words(len(one), len(two)) + one + two

def imported_model(first, second):
    assert len(first) <= 4096 and len(second) <= 4096
    model = Model()
    model.fds = [[0, None, False] for _ in range(8)]
    model.ofds = [[0, None, 0, 0, 0, 0] for _ in range(8)]
    model.inodes = [[1, len(data), bytearray(data.ljust(4096, b'\0'))]
                    for data in (first, second)]
    return model

def canonical(model):
    return model.encode() + words(PIN_MAGIC, 1, 0, 0)

def imported_state(first, second):
    return canonical(imported_model(first, second))

def saved_registers(number=0, fd=0, address=0, count=0, offset=0):
    result = bytearray(words(*(0xB730000000000000 + i for i in range(16))))
    for at, value in ((0, number), (24, fd), (32, address), (40, count), (64, offset)):
        struct.pack_into('<Q', result, at, value & MASK)
    return bytes(result)

def provider_source(kind):
    relative, export = PROVIDERS[kind]
    original = (ROOT / relative).read_bytes()
    header, body = original.split(b'\n', 1)
    assert header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    source = (b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n' +
              ('exports(' + export + ')\n').encode() + body)
    return original, source, export

def load_checked(path, export, result_bits=32):
    path = Path(path).resolve()
    parsed = elf(path.read_bytes())
    library = C.CDLL(str(path))
    function = getattr(library, export)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint64 if result_bits == 64 else C.c_uint32
    function._library = library
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][export]['value']
    observed = C.string_at(base + section['address'], section['size'])
    assert observed == section['data'], 'loaded native text differs'
    return function, dict(full_loaded_text_sha256=fixture.sha(observed),
                         full_loaded_text_unchanged=True, export=export,
                         shared_sha256=fixture.sha(path.read_bytes()))

def build_objects(views_dir, subviews_dir, output):
    """Reuse the frozen serialized compile verifier with selected input/profile.

    The verifier's source/profile constants are restored afterward. Files,
    compiler implementations and native owner bodies remain unchanged.
    """
    import test_ext2_readonly as compile_support
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    parser = (ROOT / 'src/ext2_readonly.hepta').read_bytes()
    importer = ROOT / 'src/ext2_vfs_import.hepta'
    source = importer.read_bytes()
    suffix = parser.split(b'\n', 2)[2].replace(b'fn f0(', b'fn ext2_import_probe(', 1)
    assert source.endswith(suffix), 'original ext2 parser body changed'
    subjects = [('import', importer, source, source, 'ext2_vfs_import', subviews_dir, subviews, 64)]
    for kind, (relative, _) in PROVIDERS.items():
        original, adapted, export = provider_source(kind)
        subjects.append((kind, ROOT / relative, original, adapted, export, views_dir, views, 32))
    functions, rows = {}, {}
    saved_source, saved_profile = compile_support.SOURCE, compile_support.bootstrap
    try:
        for kind, original_path, original, code, export, compiler_dir, profile, bits in subjects:
            selected = output / (kind + '-input.hepta')
            selected.write_bytes(code)
            compile_support.SOURCE, compile_support.bootstrap = selected, profile
            shared, row = compile_support.native_build(output / kind, Path(compiler_dir).resolve())
            function, loaded = load_checked(shared, export, bits)
            functions[kind] = function
            assert original_path.read_bytes() == original
            row.update(original_source=str(original_path.relative_to(ROOT)),
                       original_source_sha256=fixture.sha(original),
                       owner_body_unchanged=True, object_path=str(output / kind / 'native-0.o'),
                       shared_path=str(shared), **loaded)
            rows[kind] = row
    finally:
        compile_support.SOURCE, compile_support.bootstrap = saved_source, saved_profile
    assert (ROOT / 'src/ext2_readonly.hepta').read_bytes() == parser
    report = dict(schema='heptakernel.ext2-vfs-build.v1', providers=rows,
                  original_ext2_body_unchanged=True,
                  original_ext2_source_sha256=fixture.sha(parser),
                  frozen_monotonic_ns=time.monotonic_ns())
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return functions, report

def operation(model, kind, *, label, fd=0, inode=1, count=0, offset=0,
              origin=0, output_at=0, clo=False, expected_error=None):
    """Create exact per-call roots reusable by native host and CPL0 guests."""
    before = canonical(model)
    fill = hashlib.shake_256(label.encode()).digest(USER_BYTES)
    provider, state_extent = kind, STATE_BYTES
    if kind == 'open':
        name = (b'alpha' if inode == 1 else b'beta') + b'\0'
        user = bytearray(fill)
        user[32:32 + len(name)] = name
        flags = 524288 if clo else 0
        request = saved_registers(257, MASK - 99, USER_BASE + 32, flags) + namespace()
        expected, _ = model.operate(0, inode, 1, 0, int(clo))
        wanted = bytes(user)
    elif kind in ('read', 'pread'):
        user = bytearray(fill)
        assert 0 <= output_at <= USER_BYTES
        request = saved_registers(0 if kind == 'read' else 17, fd,
                                  USER_BASE + output_at, count, offset)
        if expected_error is not None:
            expected, wanted = expected_error, bytes(user)
        else:
            assert count <= USER_BYTES - output_at
            expected, changed = model.operate(3 if kind == 'read' else 5, fd,
                                              count, offset, user=bytes(user[output_at:]))
            wanted = bytes(user[:output_at]) + changed
    elif kind in ('dup', 'close', 'seek'):
        provider = 'scalar' if kind == 'seek' else 'lifecycle'
        state_extent = CANONICAL_BYTES
        user = bytearray(fill[:96])
        request = saved_registers({'dup': 32, 'close': 3, 'seek': 8}[kind], fd, offset, origin)
        expected, _ = model.operate({'dup': 1, 'close': 2, 'seek': 7}[kind], fd, offset, origin)
        wanted = words(expected) + bytes(88)
    else:
        raise ValueError(kind)
    after = canonical(model)
    if expected < 0:
        assert after == before
    return dict(label=label, kind=kind, provider=provider, request=request,
                before_state=before, expected_state=after, state_extent=state_extent,
                user=bytes(user), expected_user=wanted, expected_result=expected,
                expected_native_return=0 if kind in ('dup', 'close', 'seek') else expected,
                file_bytes_compared=max(expected, 0) if kind in ('read', 'pread') else 0)

def scenario(first, second):
    """Independent opens, shared dup cursor, positional read, EOF and FD reuse."""
    model, rows = imported_model(first, second), []
    def add(kind, **kwargs):
        rows.append(operation(model, kind, label=str(len(rows)).zfill(2) + '-' + kind, **kwargs))
    add('open', inode=1, clo=True)
    add('read', fd=0, count=17, output_at=7)
    add('open', inode=1)
    add('read', fd=1, count=9, output_at=31)
    add('dup', fd=0)
    add('read', fd=2, count=31, output_at=19)
    add('pread', fd=2, count=19, offset=3, output_at=5)
    add('seek', fd=0, offset=0, origin=1)
    add('read', fd=0, count=0, output_at=4096)
    add('seek', fd=0, offset=-11, origin=2)
    add('read', fd=2, count=37, output_at=23)
    add('read', fd=0, count=23, output_at=11)
    add('pread', fd=0, count=32, offset=len(first), output_at=17)
    add('pread', fd=0, count=0, offset=(1 << 63) - 1, output_at=4096)
    add('close', fd=0)
    add('read', fd=0, count=1, output_at=3)
    add('open', inode=2)
    add('read', fd=0, count=4096)
    add('read', fd=1, count=5, output_at=29)
    add('seek', fd=2, offset=0, origin=0)
    add('read', fd=2, count=4096)
    add('read', fd=2, count=1)
    add('read', fd=8, count=1)
    add('pread', fd=8, count=1, offset=0)
    add('pread', fd=2, count=1, offset=MASK)
    add('read', fd=1, count=2, output_at=4095, expected_error=-14)
    add('pread', fd=1, count=4097, expected_error=-22)
    for fd in (1, 2, 0, 0):
        add('close', fd=fd)
    for _ in range(8):
        add('open', inode=1)
    add('open', inode=2)
    add('dup', fd=0)
    for fd in range(8):
        add('close', fd=fd)
    return rows
