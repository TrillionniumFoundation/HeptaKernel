#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent native scalar-link review: three objects, multiple exports and u8 return."""
import argparse
import ctypes as C
import hashlib
import importlib.util
import itertools
import json
import mmap
from pathlib import Path
import struct
import subprocess

HEADER = 'hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf\n'
SOURCES = {
    'provider': HEADER + '''exports(add_words,low_byte)
fn add_words(a:u64,b:u64) -> (u64) effects() entry(start)
block start(a:u64,b:u64)
  answer:u64 = int.add.wrap(a,b)
  ret(answer)
end
fn low_byte(a:u64) -> (u8) effects() entry(start)
block start(a:u64)
  answer:u8 = int.cast(a) {"mode":"wrap"}
  ret(answer)
end
''',
    'middle': HEADER + '''exports(mix_words)
import add_words(u64,u64) -> (u64) effects()
import low_byte(u64) -> (u8) effects()
fn mix_words(a:u64,b:u64) -> (u64) effects() entry(start)
block start(a:u64,b:u64)
  sum:u64 = call(a,b) {"function":"add_words"}
  small:u8 = call(sum) {"function":"low_byte"}
  wide:u64 = int.cast(small) {"mode":"wrap"}
  answer:u64 = call(sum,wide) {"function":"add_words"}
  ret(answer)
end
''',
    'caller': HEADER + '''exports(native_top)
import mix_words(u64,u64) -> (u64) effects()
import add_words(u64,u64) -> (u64) effects()
fn native_top(a:u64,b:u64) -> (u64) effects() entry(start)
block start(a:u64,b:u64)
  middle:u64 = call(a,b) {"function":"mix_words"}
  answer:u64 = call(middle,a) {"function":"add_words"}
  ret(answer)
end
''',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bundle(raws):
    offset = 16 + len(raws) * 16
    header = bytearray(b'HIALST01' + struct.pack('<Q', len(raws)))
    for raw in raws:
        header += struct.pack('<QQ', offset, len(raw))
        offset += len(raw)
    return bytes(header) + b''.join(raws)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', required=True, type=Path)
    ap.add_argument('--compiler', required=True, type=Path)
    ap.add_argument('--qualified', required=True, type=Path)
    ap.add_argument('--output', required=True, type=Path)
    args = ap.parse_args()
    root, out = args.root.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    helper = root / 'validation/native-vfs-io-syscalls-20261207/root-readback.py'
    spec = importlib.util.spec_from_file_location('independent_elf_reader', helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    Elf = module.Elf
    compiler = args.compiler.resolve()
    compiler_before = compiler.read_bytes()
    assert sha(compiler_before) == '399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936'
    qualification = json.loads((args.qualified / 'report.json').read_text())
    assert qualification['status'] == 'PASS'
    gate_object = (args.qualified / 'gate.o').read_bytes()
    gate_shared = args.qualified.resolve() / 'gate.so'
    gate_before = gate_shared.read_bytes()
    assert sha(gate_object) == qualification['native_prelink']['object_sha256']
    gate_elf, gate_so_elf = Elf(gate_object), Elf(gate_before)
    gate_text = gate_elf.bytes(gate_elf.named['.text'])
    assert gate_text == gate_so_elf.bytes(gate_so_elf.named['.text'])
    library = C.CDLL(str(gate_shared))
    gate = library.f0
    gate.argtypes = [C.c_void_p, C.c_size_t] * 3
    gate.restype = C.c_uint32
    assert C.string_at(C.cast(gate, C.c_void_p).value, len(gate_text)) == gate_text
    objects = {}
    compile_rows = []
    for name, source in SOURCES.items():
        raw = source.encode()
        (out / (name + '.hepta')).write_bytes(raw)
        process = subprocess.run([str(compiler)], input=raw, capture_output=True, env={'PATH': ''}, timeout=60)
        (out / (name + '.stdout')).write_bytes(process.stdout)
        (out / (name + '.stderr')).write_bytes(process.stderr)
        assert process.returncode == 0 and not process.stderr and process.stdout[:4] == b'\x7fELF', (name, process.returncode)
        objects[name] = process.stdout
        (out / (name + '.o')).write_bytes(process.stdout)
        compile_rows.append({'source': name, 'source_sha256': sha(raw), 'object_sha256': sha(process.stdout), 'exit_code': process.returncode})
    calls = []
    for permutation in itertools.permutations(objects):
        raw = bundle([objects[name] for name in permutation])
        mapping = mmap.mmap(-1, ((len(raw) + 4095) // 4096) * 4096)
        mapping[:len(raw)] = raw
        pointer = C.addressof(C.c_char.from_buffer(mapping))
        libc = C.CDLL(None)
        libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        libc.mprotect.restype = C.c_int
        assert libc.mprotect(pointer, len(mapping), mmap.PROT_READ) == 0
        output, workspace = C.create_string_buffer(b'\xa5' * 256, 256), C.create_string_buffer(65536)
        code = gate(pointer, len(raw), output, 256, workspace, 65536)
        assert code == 0 and mapping[:len(raw)] == raw
        marker, count, records, relocations = struct.unpack_from('<4Q', output.raw)
        assert (marker, count, records, relocations) == (3544415710694426952, 3, 8, 5)
        order = struct.unpack_from('<3Q', output.raw, 32)
        assert [permutation[index] for index in order] == ['provider', 'middle', 'caller']
        stem = '-'.join(permutation)
        (out / (stem + '.bundle')).write_bytes(raw)
        (out / (stem + '.gate-output')).write_bytes(output.raw)
        (out / (stem + '.gate-workspace')).write_bytes(workspace.raw)
        calls.append({'objects': permutation, 'code': code, 'output_sha256': sha(output.raw), 'bundle_sha256': sha(raw),
                      'topological_objects': [permutation[index] for index in order], 'records': records, 'relocations': relocations})
        assert libc.mprotect(pointer, len(mapping), mmap.PROT_READ | mmap.PROT_WRITE) == 0
        mapping.close()
    linked = out / 'three-objects.so'
    command = ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack', '-o', str(linked)]
    command += [str(out / (name + '.o')) for name in ('caller', 'provider', 'middle')]
    process = subprocess.run(command, capture_output=True, timeout=30)
    (out / 'link.stdout').write_bytes(process.stdout)
    (out / 'link.stderr').write_bytes(process.stderr)
    assert process.returncode == 0 and not process.stderr
    final = Elf(linked.read_bytes())
    assert not final.undefined and '.rela.dyn' not in final.named and '.rela.plt' not in final.named
    bindings = []
    exports = {'provider': 'add_words', 'middle': 'mix_words', 'caller': 'native_top'}
    for name, raw in objects.items():
        obj = Elf(raw)
        text = obj.bytes(obj.named['.text'])
        base = final.symbols[exports[name]] - obj.symbols[exports[name]]
        expected = bytearray(text)
        symtab = obj.named['.symtab']
        strings = obj.bytes(obj.sections[symtab[6]])
        symbols = []
        for at in range(symtab[4], symtab[4] + symtab[5], 24):
            string_index = struct.unpack_from('<I', raw, at)[0]
            symbols.append(strings[string_index:].split(b'\0', 1)[0].decode())
        rel = obj.bytes(obj.named['.rela.text'])
        declared = []
        for at in range(0, len(rel), 24):
            offset, info, addend = struct.unpack_from('<QQq', rel, at)
            symbol = symbols[info >> 32]
            assert info & 0xffffffff == 4 and addend == -4
            assert text[offset - 1] == 0xe8 and text[offset:offset + 4] == bytes(4)
            displacement = final.symbols[symbol] - (base + offset + 4)
            struct.pack_into('<i', expected, offset, displacement)
            declared.append({'offset': offset, 'symbol': symbol, 'displacement': displacement})
        assert final.at(base, len(text)) == bytes(expected)
        bindings.append({'name': name, 'original_text_sha256': sha(text), 'final_text_sha256': sha(bytes(expected)), 'relocations': declared})
    subject = C.CDLL(str(linked))
    function = subject.native_top
    function.argtypes = [C.c_uint64, C.c_uint64]
    function.restype = C.c_uint64
    load_base = C.cast(function, C.c_void_p).value - final.symbols['native_top']
    text = final.named['.text']
    assert C.string_at(load_base + text[3], text[5]) == final.bytes(text)
    observations = []
    for a, b in ((0, 0), (1, 255), ((1 << 64) - 1, 3), (0x123456789abcdef1, 0xfedcba98765432ff), (1 << 63, (1 << 63) - 1)):
        total = (a + b) & ((1 << 64) - 1)
        expected = (total + (total & 255) + a) & ((1 << 64) - 1)
        actual = function(a, b)
        assert actual == expected
        observations.append({'arguments': [a, b], 'expected': expected, 'actual': actual})
    assert compiler.read_bytes() == compiler_before and gate_shared.read_bytes() == gate_before
    assert all((out / (name + '.o')).read_bytes() == raw for name, raw in objects.items())
    result = {'status': 'PASS', 'compiler_sha256': sha(compiler_before), 'prelink_object_sha256': sha(gate_object),
              'prelink_shared_sha256': sha(gate_before), 'source_compiles': compile_rows, 'gate_calls': calls,
              'new_gate_calls': len(calls), 'new_native_scalar_calls': len(observations), 'observations': observations,
              'object_bindings': bindings, 'shared_sha256': sha(linked.read_bytes()), 'only_declared_rel32_changed': True,
              'complete_loaded_text_verified': True, 'input_identities_reread': True, 'campaign_oracle_imports': [],
              'guest_executions': 0, 'privileged_subject_execution': False, 'script_sha256': sha(Path(__file__).read_bytes()),
              'elf_reader_sha256': sha(helper.read_bytes()), 'link_command': command, 'full_linux_acceptance': 'HOLD'}
    (out / 'report.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': result['status'], 'compiled_objects': len(objects), 'gate_calls': len(calls),
                      'native_scalar_calls': len(observations), 'shared_sha256': result['shared_sha256']}))


if __name__ == '__main__':
    main()
