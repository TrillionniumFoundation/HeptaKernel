#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure native capture adaptation, independent register model and guarded buffers."""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_pmm_multi_arena import COMPILER_SHA, compile_hia, text_bytes
from test_x86_user_return_frame import CAPTURE, RESTORED, model as return_model

SOURCE = ROOT / 'src/vfs_syscall_capture.hepta'
LEGACY = ('rax', 'rbx', 'rbp', 'rdi', 'rsi', 'rdx', 'r8', 'r9', 'r10',
          'r12', 'r13', 'r14', 'r15', 'rcx', 'r11', 'rsp')
U64 = (1 << 64) - 1
CONTROLS = {
    'wrong-rdi': (b'capture_3_from:usize = const() {"value":80}',
                  b'capture_3_from:usize = const() {"value":96}'),
    'wrong-r10': (b'request_14_from:usize = const() {"value":48}',
                  b'request_14_from:usize = const() {"value":56}'),
    'ignore-rsp': (b'compare.eq(saved_rsp,want_rsp)', b'compare.eq(saved_rsp,saved_rsp)'),
    'ignore-rcx': (b'compare.eq(saved_rcx,saved_rip)', b'compare.eq(saved_rcx,saved_rcx)'),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def request(registers=None, rip=0x400123):
    regs = {name: 0x9182736450000000 + index * 0x102030405 for index, name in enumerate(RESTORED)}
    if registers:
        regs.update(registers)
    regs.update(rcx=rip, r11=0x202)
    return struct.pack('<21Q', rip, *(regs[name] & U64 for name in RESTORED),
                       rip, 0x43, 0x202, 0x602000, 0x3b)


def word(raw, index, value):
    out = bytearray(raw)
    struct.pack_into('<Q', out, index * 8, value & U64)
    return bytes(out)


def model(raw, before_request, before_capture):
    def refuse(code):
        return code, before_request, before_capture
    if (len(raw), len(before_request), len(before_capture)) != (168, 176, 128):
        return refuse(1)
    expected, *frame = struct.unpack('<21Q', raw)
    regs = dict(zip(RESTORED, frame[:15]))
    rip, cs, flags, rsp, ss = frame[15:]
    if not 0x400000 <= expected < 0x600000 or rip != expected:
        return refuse(2)
    if (cs, ss) != (0x43, 0x3b):
        return refuse(3)
    if flags != 0x202:
        return refuse(4)
    if rsp != 0x602000:
        return refuse(5)
    if regs['rcx'] != rip:
        return refuse(6)
    if regs['r11'] != flags:
        return refuse(7)
    output = struct.pack('<22Q', 1, 0, rip, cs, flags, rsp, ss,
                         *(regs[name] for name in CAPTURE))
    regs['rsp'] = rsp
    capture = struct.pack('<16Q', *(regs[name] for name in LEGACY))
    return 0, output, capture


def cases():
    base = request()
    r, s = b'\xa7' * 176, b'\xb3' * 128
    yield 'normal', base, r, s
    for i in range(21):
        for bit in range(64):
            value = struct.unpack_from('<Q', base, i * 8)[0] ^ (1 << bit)
            yield f'word-{i}-bit-{bit}', word(base, i, value), r, s
    for value in (0, 1, 4096, 0x3fffff, 0x400000, 0x5fffff, 0x600000, 1 << 47, U64):
        yield f'return-range-{value}', request(rip=value), r, s
    for length in range(177):
        yield f'input-length-{length}', (base + b'\0' * 9)[:length], r, s
    for length in range(185):
        yield f'request-length-{length}', base, b'\xa7' * length, s
    for length in range(137):
        yield f'capture-length-{length}', base, r, b'\xb3' * length
    rng = random.Random(0x5CE20261207)
    for index in range(300):
        regs = {name: rng.getrandbits(64) for name in RESTORED}
        yield f'random-{index}', request(regs, rng.randrange(0x400000, 0x600000)), rng.randbytes(176), rng.randbytes(128)


def load(path):
    fn = C.CDLL(str(path.resolve())).f0
    fn.argtypes = [C.c_void_p, C.c_uint64] * 3
    fn.restype = C.c_uint32
    return fn


def invoke(fn, raw, before_request, before_capture):
    payloads = (raw, before_request, before_capture)
    buffers = [C.create_string_buffer(b'\x91' * 32 + data + b'\x73' * 32) for data in payloads]
    originals = [buffer.raw for buffer in buffers]
    args = [value for buffer, data in zip(buffers, payloads) for value in (C.addressof(buffer) + 32, len(data))]
    result = fn(*args)
    for buffer, original, data in zip(buffers, originals, payloads):
        assert buffer.raw[:32] == original[:32] and buffer.raw[32 + len(data):] == original[32 + len(data):]
    assert buffers[0].raw == originals[0]
    return result, buffers[1].raw[32:32 + len(before_request)], buffers[2].raw[32:32 + len(before_capture)]


def guarded_worker(fn):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    class Buffer:
        def __init__(self, data, readonly, start):
            self.size = len(data)
            self.mapping = mmap.mmap(-1, 12288)
            self.base = C.addressof(C.c_char.from_buffer(self.mapping))
            self.ptr = self.base + 4096 if start else self.base + 8192 - self.size
            assert libc.mprotect(self.base, 4096, 0) == 0
            assert libc.mprotect(self.base + 8192, 4096, 0) == 0
            if data:
                C.memmove(self.ptr, data, self.size)
            if readonly:
                assert libc.mprotect(self.base + 4096, 4096, mmap.PROT_READ) == 0
        def read(self):
            return C.string_at(self.ptr, self.size)
        def close(self):
            assert libc.mprotect(self.base, 12288, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()
    count = readonly = 0
    for start in (False, True):
        for name, raw, r, s in cases():
            expected = model(raw, r, s)
            q, a, b = Buffer(raw, True, start), Buffer(r, expected[0] != 0, start), Buffer(s, expected[0] != 0, start)
            try:
                code = fn(q.ptr, q.size, a.ptr, a.size, b.ptr, b.size)
                assert q.read() == raw and (code, a.read(), b.read()) == expected, name
                count += 1
                readonly += expected[0] != 0
            finally:
                q.close(); a.close(); b.close()
    dead = Buffer(b'', True, False)
    try:
        for sizes in ((0,176,128),(168,0,128),(168,176,0)):
            assert fn(dead.ptr,sizes[0],dead.ptr,sizes[1],dead.ptr,sizes[2]) == 1
    finally:
        dead.close()
    return {'calls':count, 'refusals_with_readonly_outputs':readonly, 'inaccessible_shape_preflights':3}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--guard-worker', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guarded_worker(load(args.guard_worker)), sort_keys=True)); return
    if not args.compiler or not args.output:
        parser.error('--compiler and --output required')
    compiler, out = args.compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    paths = [SOURCE, Path(__file__).resolve(), ROOT/'tests/test_pmm_multi_arena.py',
             ROOT/'tests/test_x86_user_return_frame.py', ROOT/'compatibility/hia-toolchain-lock.json']
    frozen = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}
    report = {'schema':'heptakernel.vfs-syscall-capture-native.v1','status':'FAIL','inputs':frozen,
              'privileged_execution_on_host':False,'full_linux_acceptance':'HOLD','controls':{}}
    def build(source, stem):
        obj = compile_hia(compiler, source)
        assert obj == compile_hia(compiler, source)
        (out/(stem+'.hepta')).write_bytes(source)
        path, lib = out/(stem+'.o'), out/(stem+'.so')
        path.write_bytes(obj)
        subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(lib),str(path)],check=True)
        assert not subprocess.check_output(['nm','-u',path]).strip()
        assert text_bytes(path) == text_bytes(lib)
        return lib, {'source_sha256':sha(source),'object_sha256':sha(obj),'native_text_sha256':sha(text_bytes(path))}
    try:
        assert sha(compiler.read_bytes()) == COMPILER_SHA
        source = SOURCE.read_bytes()
        lib, identity = build(source, 'capture')
        report['subject'] = identity
        fn = load(lib)
        counts, accepted = {}, 0
        for name, raw, r, s in cases():
            actual, want = invoke(fn,raw,r,s), model(raw,r,s)
            assert actual == want, name
            code = actual[0]
            counts[code] = counts.get(code,0)+1
            if code == 0:
                result, receipt, frame = return_model(actual[1],16,b'?'*160)
                assert result == 0 and receipt == struct.pack('<2Q',0,20)
                expected = bytearray(raw[8:]); struct.pack_into('<Q',expected,112,0)
                assert frame == expected
                accepted += 1
        report.update(calls=sum(counts.values()),statuses=counts,return_constructor_model_checks=accepted)
        process = subprocess.run([sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),
                                  '--guard-worker',str(lib)],capture_output=True,timeout=60)
        (out/'guards.stdout').write_bytes(process.stdout);(out/'guards.stderr').write_bytes(process.stderr)
        assert process.returncode == 0, (process.returncode,process.stderr)
        report['guards'] = json.loads(process.stdout)
        for name,(old,new) in CONTROLS.items():
            assert source.count(old)==1,name
            changed=source.replace(old,new); mutant, record=build(changed,name); mutated=load(mutant)
            detected=None
            for case,raw,r,s in cases():
                if invoke(mutated,raw,r,s)!=model(raw,r,s):detected=case;break
            assert detected is not None,name
            report['controls'][name]={**record,'detected_by':detected,'binary_patched':False}
        assert {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}==frozen
        report['status']='PASS'
    finally:
        (out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:report[k] for k in ('status','calls','statuses','return_constructor_model_checks','guards')},sort_keys=True))


if __name__ == '__main__':
    main()
