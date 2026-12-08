#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native ftruncate: byte-level oracle, original owners, Linux and guard pages."""
from __future__ import annotations
import argparse
import ctypes as C
import itertools
import json
import mmap
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_pmm_multi_arena import compile_hia, text_bytes, COMPILER_SHA
from test_guest_open_native import invoke, words, get, signed
import test_guest_open_truncate_native as original
from test_x86_vfs_fcntl_syscalls import raw_syscall
from vfs_truncate_syscall_support import SOURCE, OWNER, EXEC, binding, bodies, sha

U64, MAX, PIN = (1 << 64) - 1, (1 << 63) - 1, 3544385981132393288
HIGH = 0xaabbccdd00000000


def saved(fd=0, length=0, nr=77):
    q = bytearray(words(*(0x8135000000000000 + i for i in range(16))))
    for at, value in ((0, nr), (24, fd), (32, length)):
        struct.pack_into('<Q', q, at, value & U64)
    return bytes(q)


def layout(mode=3, cursor=3, size=6, fd=0, ofd=0, inode=0, alias=7, append=0):
    m = original.Model()
    m.fds[fd] = [m.fds[fd][0], ofd, False]
    refs = 1
    if alias is not None and alias != fd:
        m.fds[alias] = [m.fds[alias][0], ofd, True]
        refs += 1
    m.ofds[ofd] = [m.ofds[ofd][0], inode, cursor, mode, append, refs]
    m.inodes[inode][1] = size
    m.inodes[inode][2][:] = bytes((i * 43 + 7) % 256 for i in range(4096))
    return m


def state_of(model, active=0, full=True, epoch=1, version=None):
    if not full:
        return model.encode()
    if version is None:
        version = model.inodes[active - 1][0] if active else 0
    return model.encode() + words(PIN, epoch, active, version)


def with_word(state, at, value):
    out = bytearray(state)
    struct.pack_into('<Q', out, at, value & U64)
    return bytes(out)


def fd_valid(state, fd):
    generation, obj, mode, reserved = get(state, fd * 32, 4)
    tag, flags = get(state, 256 + 16 * fd, 2)
    if not (obj <= 8 and mode <= 3 and reserved == 0 and tag == generation
            and flags <= 1 and (obj == 0) == (mode == 0)):
        return False
    if obj == 0:
        return flags == 0
    _, inode, _, access, _, refs = get(state, 384 + 48 * (obj - 1), 6)
    return inode != 0 and access == mode and refs != 0


def graph_valid(state):
    if any(not fd_valid(state, fd) for fd in range(8)):
        return False
    references = [get(state, fd * 32 + 8) for fd in range(8)]
    for ofd in range(8):
        epoch, inode, cursor, mode, flags, refs = get(state, 384 + 48 * ofd, 6)
        if refs != references.count(ofd + 1):
            return False
        if inode == 0:
            if (cursor, mode, flags, refs) != (0, 0, 0, 0):
                return False
        elif not (epoch > 0 and inode <= 2 and cursor <= MAX and 1 <= mode <= 3
                  and flags in (0, 1024) and refs > 0):
            return False
    return get(state, 776) <= 4096 and get(state, 4888) <= 4096


def pin_valid(state):
    magic, epoch, inode, version = get(state, 8992, 4)
    return (magic == PIN and epoch > 0 and inode <= 2
            and version == (get(state, 768 + 4112 * (inode - 1)) if inode else 0))


def active_writer(state):
    active = get(state, 9008)
    return any(get(state, 392 + i * 48) == active and get(state, 408 + i * 48) & 2
               for i in range(8))


def expected(q, r, state):
    """Independent object decoding; no native helper participates in the oracle."""
    if len(q) != 128 or len(r) != 96 or len(state) not in (8992, 9024):
        return 1, r, state
    def answer(value, after=state):
        return 0, words(value) + bytes(88), after
    nr, rawfd, length = (get(q, at) for at in (0, 24, 32))
    if nr != 77:
        return answer(-38)
    if length > MAX:
        return answer(-22)
    fd = rawfd & 0xffffffff
    if fd >= 8:
        return answer(-9)
    if not fd_valid(state, fd):
        return answer(-5)
    _, obj, mode, _ = get(state, fd * 32, 4)
    if obj == 0:
        return answer(-9)
    if not mode & 2:
        return answer(-22)
    if not graph_valid(state):
        return answer(-5)
    if len(state) == 9024 and (not pin_valid(state) or active_writer(state)):
        return answer(-5)
    if length > 4096:
        return answer(-27)
    inode = get(state, 384 + 48 * (obj - 1) + 8)
    base = 768 + 4112 * (inode - 1)
    epoch, previous = get(state, base, 2)
    if length == previous:
        return answer(0)
    if epoch == U64:
        return answer(-75)
    after = bytearray(state)
    lower, upper = sorted((length, previous))
    after[base + 16 + lower:base + 16 + upper] = bytes(upper - lower)
    struct.pack_into('<2Q', after, base, epoch + 1, length)
    return answer(0, bytes(after))


def load(path):
    lib = C.CDLL(str(path))
    fn = lib.f0
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    fn.library = lib
    return fn


def campaign(fn):
    calls, groups, results = 0, {}, {}
    def check(q, state, group, reply=b'?' * 96):
        nonlocal calls
        want = expected(q, reply, state)
        got = invoke(fn, q, reply, state)
        assert got == want, (group, len(q), len(reply), len(state),
                            [get(q, at) for at in (0, 24, 32)] if len(q) >= 40 else None,
                            got[0], signed(get(got[1])) if len(got[1]) >= 8 else None,
                            signed(get(want[1])) if len(want[1]) >= 8 else None)
        assert got[2][:768] == state[:768] and got[2][8992:] == state[8992:]
        if got[0] or signed(get(got[1])) < 0:
            assert got[2] == state
        calls += 1; groups[group] = groups.get(group, 0) + 1
        result = 'shape' if got[0] else str(signed(get(got[1])))
        results[result] = results.get(result, 0) + 1
    for full, mode, append, cursor, size, length in itertools.product(
            (False, True), (1, 2, 3), (0, 1024), (0, 3, MAX),
            (0, 1, 6, 4095, 4096), (0, 1, 6, 4095, 4096, 4097, MAX, -1)):
        check(saved(HIGH, length), state_of(layout(mode, cursor, size, append=append), full=full), 'resize-boundaries')
    for fd, ofd, inode, active, length in itertools.product(range(8), (0, 3, 7), (0, 1), (0, 1, 2), (0, 6, 9)):
        check(saved(HIGH | fd, length), state_of(layout(fd=fd, ofd=ofd, inode=inode, alias=(fd + 3) % 8), active), 'identities-and-pin')
    good = state_of(layout(), 2)
    for at, value, fd, length in itertools.product(
            (0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424, 440, 768, 776, 4888, 8992, 9000, 9008, 9016),
            (0, 9, U64), (0, 8), (0, 4097, -1)):
        check(saved(fd, length), with_word(good, at, value), 'corruption-and-priority')
    for writer_ofd, writer_mode, active in itertools.product(range(8), (1, 2, 3), (1, 2)):
        m = layout(ofd=0 if writer_ofd else 7, inode=2 - active, alias=None)
        m.fds[7] = [m.fds[7][0], writer_ofd, False]
        m.ofds[writer_ofd] = [m.ofds[writer_ofd][0], active - 1, 0, writer_mode, 0, 1]
        check(saved(0, 1), state_of(m, active), 'entire-writer-graph')
    for epoch, length in itertools.product((0, U64 - 1, U64), (0, 6, 4096)):
        check(saved(0, length), with_word(good, 768, epoch), 'epoch-and-noop')
    for fd, length in itertools.product((0, HIGH, 7, 3, 8, U64), (0, 1, MAX, -1)):
        check(saved(fd, length), good, 'fd-narrowing')
    for nr in (0, 1, 8, 76, 78, HIGH | 77, U64):
        check(saved(nr=nr), good, 'full-syscall-number')
    q = saved()
    for a, b, c in ((q[:-1], b'?' * 96, good), (q + b'x', b'?' * 96, good),
                    (q, b'?' * 95, good), (q, b'?' * 97, good),
                    (q, b'?' * 96, good[:-1]), (q, b'?' * 96, good + b'x')):
        check(a, c, 'view-shapes', b)
    return dict(calls=calls, groups=groups, results=results,
                complete_request_reply_and_state_compared=True, all_fd_ofd_and_pin_bytes_unchanged=True)


def mutations(source):
    good = state_of(layout(), 2)
    badpin = with_word(good, 8992, 0)
    writer = state_of(layout(), 1)
    no_op = with_word(good, 768, U64)
    specs = {
      'wrong-length-register': ('length_at:u64 = const() {"value":32}', 'length_at:u64 = const() {"value":40}', saved(0, 1), good),
      'full-width-fd': ('descriptor_mask:u64 = const() {"value":4294967295}', 'descriptor_mask:u64 = const() {"value":18446744073709551615}', saved(HIGH, 1), good),
      'negative-after-fd': ('length_good:bool = compare.le(length_value,length_max)', 'length_good:bool = const() {"value":true}', saved(8, -1), good),
      'ignore-write-mode': ('mode_allowed:bool = compare.ne(mode_access,mode_zero)', 'mode_allowed:bool = const() {"value":true}', saved(0, 1), state_of(layout(mode=1))),
      'skip-graph': ('graph_valid:bool = call(graph_s) {"function":"tr_state_valid"}', 'graph_valid:bool = const() {"value":true}', saved(0, 1), with_word(good, 424, 9)),
      'skip-pin': ('pin_valid:bool = call(pin_s) {"function":"tr_exec_pin_valid"}', 'pin_valid:bool = const() {"value":true}', saved(0, 1), badpin),
      'skip-writer': ('writers_busy:bool = call(writers_s,writers_inode) {"function":"tr_exec_writable"}', 'writers_busy:bool = const() {"value":false}', saved(0, 1), writer),
      'skip-active-version': ('active_good:bool = compare.eq(active_epoch,active_version)', 'active_good:bool = const() {"value":true}', saved(0, 1), with_word(good, 9016, 99)),
      'omit-zero': ('  _ = buffer.store(zero_s,zero_at,zero_value)\n', '', saved(0, 1), good),
      'omit-size': ('  metadata_size:u32 = call(metadata_s,metadata_size_at,metadata_length) {"function":"tr_put"}\n', '', saved(0, 1), good),
      'omit-epoch': ('  metadata_version:u32 = call(metadata_s,metadata_base,metadata_next) {"function":"tr_put"}\n', '', saved(0, 1), good),
      'ignore-epoch-exhaustion': ('epoch_room:bool = compare.lt(epoch_value,epoch_max)', 'epoch_room:bool = const() {"value":true}', saved(0, 1), no_op),
      'noop-consumes-epoch': ('inode_same:bool = compare.eq(inode_old,inode_length)', 'inode_same:bool = const() {"value":false}', saved(0, 6), no_op),
      'ignore-capacity': ('capacity_fits:bool = compare.le(capacity_length,capacity_max)', 'capacity_fits:bool = const() {"value":true}', saved(0, 4097), good),
      'write-shared-cursor': ('  metadata_result:u32 = const() {"value":0}\n', '  wrong_at:u64 = const() {"value":400}\n  wrong_cursor:u32 = call(metadata_s,wrong_at,metadata_length) {"function":"tr_put"}\n  metadata_result:u32 = const() {"value":0}\n', saved(0, 1), good),
      'mutate-pin': ('  metadata_result:u32 = const() {"value":0}\n', '  wrong_at:u64 = const() {"value":9000}\n  wrong_pin:u32 = call(metadata_s,wrong_at,metadata_length) {"function":"tr_put"}\n  metadata_result:u32 = const() {"value":0}\n', saved(0, 9), good),
    }
    result = {}
    for name, (old, new, q, state) in specs.items():
        assert source.count(old.encode()) == 1, name
        result[name] = (source.replace(old.encode(), new.encode()), q, state)
    return result


def reference_campaign(fn, original_functions):
    calls = 0
    for mode, append, inode, cursor, size, length in itertools.product(
            (1, 2, 3), (0, 1024), (0, 1), (0, 3, MAX), (0, 6, 4096), (0, 1, 6, 4096, 4097, -1)):
        m = layout(mode, cursor, size, inode=inode, append=append)
        before = m.encode(); q = saved(HIGH, length)
        expected_value, after, _, _ = original.compose(original_functions, before, 8, HIGH, length)
        rc, reply, state = invoke(fn, q, b'?' * 96, before)
        assert rc == 0 and signed(get(reply)) == expected_value and state == after
        assert reply[8:] == bytes(88); calls += 1
    return dict(calls=calls, original_plan_ram_and_publication_executed=True)


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    page = mmap.PAGESIZE; libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]; libc.mprotect.restype = C.c_int
    rows = []
    class Buffer:
        def __init__(self, data, readonly=False, at_start=False):
            self.size = len(data); pages = max(1, (self.size + page - 1) // page)
            self.extent = (pages + 2) * page; self.mapping = mmap.mmap(-1, self.extent)
            self.base = C.addressof(C.c_char.from_buffer(self.mapping))
            self.ptr = self.base + page if at_start else self.base + (pages + 1) * page - self.size
            C.memmove(self.ptr, bytes(data), self.size)
            assert libc.mprotect(self.base, page, 0) == libc.mprotect(self.base + (pages + 1) * page, page, 0) == 0
            if readonly: assert libc.mprotect(self.base + page, pages * page, mmap.PROT_READ) == 0
        def read(self): return C.string_at(self.ptr, self.size)
        def close(self):
            assert libc.mprotect(self.base, self.extent, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()
    good = state_of(layout(), 2)
    for at_start, full, length in itertools.product((False, True), (False, True), (0, 6, 4096, 4097, -1)):
        state = good if full else good[:8992]; q = saved(HIGH, length); reply = b'?' * 96
        qs, rs, ss = Buffer(q, True, at_start), Buffer(reply, False, at_start), Buffer(state, length in (6, 4097, -1), at_start)
        try:
            code = fn(qs.ptr, 128, rs.ptr, 96, ss.ptr, len(state))
            assert (code, rs.read(), ss.read()) == expected(q, reply, state) and qs.read() == q
            rows.append(dict(kind='exact-extent', start=at_start, state_bytes=len(state), length=length))
        finally: qs.close(); rs.close(); ss.close()
    dead = Buffer(b'', True)
    try:
        for lengths in ((127, 96, 9024), (128, 95, 9024), (128, 96, 9023), (128, 97, 8992)):
            assert fn(*(x for n in lengths for x in (dead.ptr, n))) == 1
            rows.append(dict(kind='inaccessible-shapes', lengths=lengths))
        for q, wanted in ((saved(nr=0), -38), (saved(8, -1), -22), (saved(8, 0), -9)):
            qs, rs = Buffer(q, True), Buffer(b'?' * 96)
            try:
                assert fn(qs.ptr, 128, rs.ptr, 96, dead.ptr, 9024) == 0
                assert rs.read() == words(wanted) + bytes(88) and qs.read() == q
                rows.append(dict(kind='unread-state', result=wanted))
            finally: qs.close(); rs.close()
    finally: dead.close()
    # Align the inode beginning to a page: no FD/OFD write can survive RO.
    for inode, length, align in itertools.product((0, 1), (0, 9), ('inode', 'pin')):
        state = state_of(layout(inode=inode), 2 - inode)
        q, reply = saved(0, length), b'?' * 96
        mapping = mmap.mmap(-1, 7 * page); base = C.addressof(C.c_char.from_buffer(mapping))
        aligned_at = 768 + inode * 4112 if align == 'inode' else 8992
        ptr = base + page + (-aligned_at % page)
        C.memmove(ptr, state, len(state))
        start = ptr + aligned_at
        assert start % page == 0
        if align == 'inode':
            assert libc.mprotect(base + page, start - base - page, mmap.PROT_READ) == 0
        else:
            assert libc.mprotect(start, page, mmap.PROT_READ) == 0
        qs, rs = Buffer(q, True), Buffer(reply)
        try:
            code = fn(qs.ptr, 128, rs.ptr, 96, ptr, 9024)
            assert (code, rs.read(), C.string_at(ptr, 9024)) == expected(q, reply, state)
            rows.append(dict(kind='read-only-' + align, inode=inode + 1, length=length))
        finally:
            assert libc.mprotect(base, 7 * page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close(); qs.close(); rs.close()
    return dict(status='PASS', calls=len(rows), rows=rows)


def linux_campaign(fn):
    raw = raw_syscall(); rows = []
    for mode, append, cursor, size, length, high in itertools.product(
            (1, 2, 3), (0, 1024), (0, 3, MAX), (0, 6, 31), (0, 1, 6, 32, -1), (False, True)):
        master = os.memfd_create('hepta-truncate-reference')
        fd = alias = None
        try:
            m = layout(mode, cursor, size, append=append)
            backing = bytes(m.inodes[0][2][:size])
            os.write(master, backing)
            fd = os.open('/proc/self/fd/' + str(master), (mode - 1) | append)
            alias = os.dup(fd)
            assert raw(8, fd, cursor, 0) == cursor
            request = saved(HIGH if high else 0, length)
            rc, reply, after = invoke(fn, request, b'?' * 96, state_of(m))
            value = signed(get(reply)); linux = raw(77, (HIGH | fd) if high else fd, length & U64)
            assert rc == 0 and value == linux
            expected_state = expected(request, b'?' * 96, state_of(m))[2]
            assert after == expected_state and reply[8:] == bytes(88)
            final_size = get(after, 776)
            assert os.fstat(master).st_size == final_size
            assert os.pread(master, final_size + 1, 0) == after[784:784 + final_size]
            assert raw(8, fd, 0, 1) == raw(8, alias, 0, 1) == cursor
            rows.append(dict(mode=mode, append=append, cursor=cursor, old_size=size,
                             length=length, high_fd=high, result=value,
                             final_file_sha256=sha(after[784:784 + final_size]), shared_offsets_unchanged=True))
        finally:
            for handle in (alias, fd, master):
                if handle is not None: os.close(handle)
    for fd, length in itertools.product((U64, 8), (-1, 0, MAX)):
        value = raw(77, U64, length & U64)
        rc, reply, after = invoke(fn, saved(fd, length), b'?' * 96, state_of(layout()))
        assert rc == 0 and signed(get(reply)) == value
        rows.append(dict(kind='invalid-fd-negative-order', logical_fd=fd, length=length, result=value))
    return dict(status='PASS', calls=len(rows), linux_release=os.uname().release, rows=rows,
                backing='memfd', capacity_policy_above_4096_excluded_from_linux_equivalence=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler', type=Path); ap.add_argument('--output', type=Path)
    ap.add_argument('--guard-worker', type=Path); args = ap.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker)), sort_keys=True)); return
    if not args.compiler or not args.output: ap.error('compiler and output required')
    compiler = args.compiler.resolve(); out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    assert sha(compiler.read_bytes()) == COMPILER_SHA
    paths = {SOURCE, OWNER, EXEC, ROOT / 'src/vfs_ram_file_truncate.hepta', ROOT / 'compatibility/hia-toolchain-lock.json',
             ROOT / 'Makefile', ROOT / 'tools/vfs_native_truncate_syscalls.mk',
             ROOT / '.github/workflows/native-vfs-truncate-syscalls.yml'}
    paths.update(Path(m.__file__).resolve() for m in tuple(sys.modules.values()) if getattr(m, '__file__', None)
                 and Path(m.__file__).resolve().is_relative_to(ROOT))
    inputs = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
    for p in paths:
        dest = out / 'inputs' / p.relative_to(ROOT); dest.parent.mkdir(parents=True, exist_ok=True); dest.write_bytes(p.read_bytes())
    tools = {name: dict(path=str(p), sha256=sha(p.read_bytes())) for name, p in
             {'python': Path(sys.executable).resolve(), **{n: Path(shutil.which(n)).resolve() for n in ('ld', 'objcopy', 'nm')}}.items()}
    report = dict(schema='heptakernel.native-vfs-truncate-syscalls.v1', status='FAIL',
                  compiler_sha256=COMPILER_SHA, binding=binding(), inputs=inputs, tools=tools,
                  controls={}, full_linux_acceptance='HOLD', actual_guest_runs=0)
    def build(source, name):
        obj, lib = out / (name + '.o'), out / (name + '.so')
        native = compile_hia(compiler, source)
        assert native == compile_hia(compiler, source)
        obj.write_bytes(native); (out / (name + '.hepta')).write_bytes(source)
        subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(lib), str(obj)], check=True)
        assert not subprocess.check_output(['nm', '-u', obj]).strip()
        text = text_bytes(obj); assert text == text_bytes(lib)
        return load(lib), dict(source_sha256=sha(source), object_sha256=sha(native), shared_sha256=sha(lib.read_bytes()),
                               native_text_sha256=sha(text), native_text_bytes=len(text)), lib
    try:
        source = SOURCE.read_bytes(); fn, subject, shared = build(source, 'subject'); report['subject'] = subject
        report['campaign'] = campaign(fn)
        reference = {}
        for name, p in (('owner', OWNER), ('trunc', ROOT / 'src/vfs_ram_file_truncate.hepta')):
            reference[name], record, _ = build(p.read_bytes(), 'original-' + name)
            report.setdefault('original_subjects', {})[name] = record
        report['original_comparison'] = reference_campaign(fn, reference)
        report['linux'] = linux_campaign(fn)
        command = [sys.executable, '-I', '-S', '-B', __file__, '--guard-worker', str(shared)]
        process = subprocess.run(command, capture_output=True, text=True)
        (out / 'guards.stdout').write_text(process.stdout); (out / 'guards.stderr').write_text(process.stderr)
        report['guard_process'] = dict(command=command, returncode=process.returncode)
        assert process.returncode == 0 and not process.stderr, (process.returncode, process.stderr)
        report['guards'] = json.loads(process.stdout)
        for name, (changed, q, state) in mutations(source).items():
            control, record, _ = build(changed, name)
            assert record['native_text_sha256'] != subject['native_text_sha256']
            normal = invoke(fn, q, b'?' * 96, state); wrong = invoke(control, q, b'?' * 96, state)
            assert normal == expected(q, b'?' * 96, state) and wrong != normal, name
            report['controls'][name] = dict(record, status='DETECTED', normal_result=signed(get(normal[1])),
                                           wrong_result=signed(get(wrong[1])), request_hex=q.hex(),
                                           state_before_sha256=sha(state), normal_state_sha256=sha(normal[2]),
                                           wrong_state_sha256=sha(wrong[2]), returned_normally=True)
        assert inputs == {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}
        report['status'] = 'PASS'
    finally:
        (out / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], calls=report['campaign']['calls'],
                         original=report['original_comparison']['calls'], linux=report['linux']['calls'],
                         guards=report['guards']['calls'], controls=len(report['controls'])), sort_keys=True))


if __name__ == '__main__': main()
