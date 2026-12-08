#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source controls and exact native-code observers for linked I/O."""
from __future__ import annotations
import ctypes as C
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_vfs_linked_io as build
from hia_link_scalar_support import elf, sha
from test_pmm_multi_arena import compile_hia


def load_checked(path: Path, exported: str = build.EXPORT):
    path = Path(path).resolve()
    parsed = elf(path.read_bytes())
    library = C.CDLL(str(path)); function = getattr(library, exported)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3; function.restype = C.c_uint32
    text = parsed["sections"][".text"]
    base = C.cast(function, C.c_void_p).value - parsed["symbols"][exported]["value"]
    assert C.string_at(base + text["address"], text["size"]) == text["data"]
    return library, function, dict(path=str(path), exported=exported, shared_sha256=sha(path.read_bytes()),
                                    full_loaded_text_sha256=sha(text["data"]), full_loaded_text_unchanged=True)


def core_provider(compiler: Path, output: Path, name: str, source: bytes):
    output.mkdir(parents=True, exist_ok=False)
    raw = compile_hia(compiler, source); repeated = compile_hia(compiler, source)
    assert raw == repeated
    obj = output / (name + ".o"); obj.write_bytes(raw)
    (output / (name + ".compile-1.stdout")).write_bytes(repeated)
    (output / (name + ".hepta")).write_bytes(source)
    shared = output / (name + ".so")
    subprocess.run(["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack",
                    "-o", str(shared), str(obj)], capture_output=True, check=True)
    assert not subprocess.check_output(["nm", "-u", str(shared)]).strip()
    original_text = elf(raw)["sections"][".text"]["data"]
    assert elf(shared.read_bytes())["sections"][".text"]["data"] == original_text
    library, function, receipt = load_checked(shared, "f0")
    receipt.update(source_sha256=sha(source), object_sha256=sha(raw), compiler_sha256=sha(compiler.read_bytes()),
                   original_text_sha256=sha(original_text), empty_PATH_identical_compiles=2)
    return library, function, receipt


def router_controls(source: bytes | None = None) -> dict[str, bytes]:
    source = build.SOURCE.read_bytes() if source is None else source
    def replace(old, new):
        old = old.encode(); new = new.encode()
        assert source.count(old) == 1, old
        return source.replace(old, new)
    swap = source.replace(b'{"function":"vfs_exec_io_syscalls"}', b'{"function":"TEMP"}')
    swap = swap.replace(b'{"function":"vfs_exec_pio_syscalls"}', b'{"function":"vfs_exec_io_syscalls"}')
    swap = swap.replace(b'{"function":"TEMP"}', b'{"function":"vfs_exec_pio_syscalls"}')
    return {
        "swap-providers": swap,
        "truncate-number": replace('width:usize = const() {"value":8}', 'width:usize = const() {"value":4}'),
        "skip-shape": replace('all_exact:bool = bool.and(request_user_exact,state_exact)',
                              'all_exact:bool = const() {"value":true}'),
        "wrong-number-register": replace('  octet:u8 = buffer.load(byte_q,byte_i)',
            '  extra:usize = const() {"value":8}\n  wrong_at:usize = int.add.wrap(byte_i,extra)\n  octet:u8 = buffer.load(byte_q,wrong_at)'),
        "suppress-sequential-result": replace('  ret(sequential_result)',
            '  wrong_result:u32 = const() {"value":0}\n  ret(wrong_result)'),
        "omit-pwrite": replace('positional_write:u64 = const() {"value":18}',
                               'positional_write:u64 = const() {"value":19}'),
    }


def routing_probe_source(symbol: str, value: int) -> bytes:
    """A constant native import witness, explicitly not a file implementation."""
    return ("hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n"
            f"fn {symbol}(request:readbuf,user:mutbuf,state:mutbuf) -> (u32) effects(read,write,trap) entry(start)\n"
            "block start(request:readbuf,user:mutbuf,state:mutbuf)\n"
            f'  value:u32 = const() {{"value":{value}}}\n'
            "  ret(value)\nend\n").encode()
