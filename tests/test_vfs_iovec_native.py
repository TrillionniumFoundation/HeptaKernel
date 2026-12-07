#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native HIA composition, independent complete-state model and raw Linux oracle."""
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_native import (LOCK, U64, get, invoke, prepare, put,
                                    signed, words)
from test_guest_pio_native import compile_subject
from vfs_iovec_model import (PAGE, PLAN, cases, initial, materialize, operate,
                            prepare_plan, rel)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def request(owner, op, pointer, count, base, phase=0):
    return words(phase, op, pointer, count, base, get(owner, 80),
                 get(owner, 112), get(owner, 104), get(owner, 72), get(owner, 48))


def compose(funcs, state, op, fd, page, pointer, count, base=0x600000, damage=None):
    """The same stage ordering as the guest adapter, with native owners throughout."""
    q, rc, admission = prepare(funcs['owner'], state, op + 3, fd, 0)
    if rc or signed(get(admission, 8)):
        return signed(get(admission, 8)), state, page, None
    header = request(admission, op, pointer, count, base)
    rc, plan, untouched = invoke(funcs['iov'], header, b'?' * PLAN, page)
    assert untouched == page, 'planning changed the snapshot'
    if rc:
        return rc, state, page, None
    count = get(plan, 8)
    if not count:
        return 0, state, page, plan
    q, rc, owner = prepare(funcs['owner'], state, op + 3, fd, count)
    assert rc == 0 and get(owner, 8) == 0
    payload = plan[4160:4160 + count] if op else b'?' * count
    ram_q = words(op, get(owner, 48), count) + (payload if op else b'')
    _, ram_reply, work = invoke(funcs['ram'], ram_q, b'?' * 4128, owner[96:])
    if damage is not None:
        plan, ram_reply, work = damage(plan, ram_reply, work)
    phase_one = words(1) + header[8:] + ram_reply
    rc, bound, preview = invoke(funcs['iov'], phase_one, plan, page)
    assert bound == plan, 'verification wrote the plan'
    if rc:
        assert preview == page, 'rejected plan changed user preview'
        return rc, state, page, plan
    transaction = words(2) + q[8:] + owner[:96] + work + ram_reply
    assert len(transaction) == 8392
    rc, flat, after = invoke(funcs['owner'], transaction, payload, state)
    if rc < 0:
        assert after == state, 'failed scalar publication changed canonical state'
        return rc, state, page, plan
    assert rc == count
    if not op:
        assert flat == ram_reply[32:32 + count]
    return rc, after, page if op else preview, plan


def campaign(funcs, specs, records=None):
    checks = 0
    for spec in specs:
        page, pointer, count = materialize(spec)
        model = initial(spec)
        state = model.encode()
        op, fd = spec['op'], spec.get('fd', 0)
        want, expected_page = operate(model, op, fd, page, pointer, count, 0x600000)
        result, after, actual_page, plan = compose(funcs, state, op, fd, page, pointer, count)
        assert (result, after, actual_page) == (want, model.encode(), expected_page), (spec['name'], result, want)
        if want < 0 or want == 0:
            assert after == state and actual_page == page, spec['name']
        if plan is not None:
            before = initial(spec)
            desc, inode = before.ofds[0], before.inodes[0]
            error, predicted = prepare_plan(op, page, pointer, count, 0x600000,
                                            desc[2], inode[1], desc[4])
            assert error == 0 and plan == predicted, spec['name']
        if records is not None:
            records.append({'name': spec['name'], 'result': result,
                            'canonical_sha256': sha(after), 'user_sha256': sha(actual_page),
                            'plan_sha256': sha(plan) if plan is not None else None})
        checks += 1
    return checks


def random_cases():
    rnd = random.Random(202612071920)
    result = []
    for i in range(350):
        nr = rnd.randrange(0, 9)
        vecs = []
        for j in range(nr):
            address = rnd.choice([rel(rnd.randrange(256, 4096)), rel(4096), 0, 1 << 63])
            length = rnd.choice([0, 1, 2, 7, 15, 64, 4096, (1 << 63), U64])
            vecs.append((address, length))
        result.append({'name': f'random-{i}', 'op': rnd.randrange(2),
            'mode': rnd.randrange(1, 4), 'cursor': rnd.choice([0, 1, 5, 4094, 4096, 8192]),
            'flags': rnd.choice([0, 1024]), 'size': rnd.randrange(0, 4097),
            'vectors': vecs, 'table': rnd.choice([0, 1, 32, 4000, 4080]),
            'fd': rnd.choice([0, 0, 1, U64, 5 << 32])})
    return result


def corruption_campaign(fn):
    count = 0
    for op in (0, 1):
        spec = {'op': op, 'vectors': [(rel(768), 3), (rel(1024), 2)]}
        page, pointer, nr = materialize(spec)
        q = words(0, op, pointer, nr, 0x600000, 0, 0, 6, 0, 101)
        rc, plan, untouched = invoke(fn, q, b'?' * PLAN, page)
        assert rc == 0 and untouched == page
        ram = words(0, 5, 5, 102) + b'ABCDE' + bytes(4091)
        staged = words(1) + q[8:] + ram
        for offset in range(PLAN):
            damaged = bytearray(plan); damaged[offset] ^= 1
            rc, after, user = invoke(fn, staged, damaged, page)
            assert rc == -5 and after == damaged and user == page, ('plan-byte', op, offset, rc)
            count += 1
        for offset in (8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104):
            changed = bytearray(staged); changed[offset] ^= 1
            if offset == 56:
                # A size of seven still produces the exact same five-byte plan.
                # Shrink below the requested prefix to test a material change.
                put(changed, 56, 4)
                if op:
                    # A nonappend write is independent of the old inode size;
                    # the canonical scalar owner binds that identity separately.
                    continue
            rc, after, user = invoke(fn, changed, plan, page)
            assert rc == -5 and after == plan and user == page, ('context', op, offset, rc)
            count += 1
        for offset in (0, 8, 16, 24):
            changed = bytearray(page); changed[offset] ^= 1
            rc, after, user = invoke(fn, staged, plan, changed)
            assert rc == -5 and after == plan and user == changed
            count += 1
        if op:
            changed = bytearray(page); changed[769] ^= 1
            rc, after, user = invoke(fn, staged, plan, changed)
            assert rc == -5 and after == plan and user == changed
            count += 1
        equivalent = bytearray(staged); put(equivalent, 24, (19 << 32) | nr)
        rc, after, user = invoke(fn, equivalent, plan, page)
        assert rc == 0 and after == plan
        count += 1
    for qn, rn, un in ((0, PLAN, PAGE), (79, PLAN, PAGE), (81, PLAN, PAGE),
                       (80, PLAN - 1, PAGE), (80, PLAN + 1, PAGE),
                       (80, PLAN, PAGE - 1), (80, PLAN, PAGE + 1)):
        rc, _, _ = invoke(fn, bytes(qn), b'?' * rn, bytes(un))
        assert rc == -5
        count += 1
    return count


def protected_campaign(fn):
    libc = C.CDLL(None, use_errno=True)
    prot = libc.mprotect
    prot.argtypes = [C.c_void_p, C.c_size_t, C.c_int]; prot.restype = C.c_int
    runs = 0
    for op, phase, damage in ((0, 0, False), (1, 0, False), (0, 1, False),
                              (1, 1, False), (0, 1, True), (1, 1, True)):
        page, pointer, nr = materialize({'vectors': [(rel(768), 2), (rel(1024), 3)]})
        q = words(0, op, pointer, nr, 0x600000, 0, 0, 6, 0, 101)
        _, plan, _ = invoke(fn, q, b'?' * PLAN, page)
        if phase:
            q = words(1) + q[8:] + words(0, 5, 5, 102) + b'abcde' + bytes(4091)
        if damage:
            plan = plan[:-1] + bytes([plan[-1] ^ 1])
        pid = os.fork()
        if pid == 0:
            try:
                with mmap.mmap(-1, 13 * PAGE, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
                    base = C.addressof(C.c_char.from_buffer(mapping))
                    qp, rp, up = base + 3 * PAGE - len(q), base + 8 * PAGE - PLAN, base + 10 * PAGE
                    C.memmove(qp, q, len(q)); C.memmove(rp, plan, PLAN); C.memmove(up, page, PAGE)
                    for index in (3, 4, 8, 9, 11, 12):
                        assert prot(base + index * PAGE, PAGE, 0) == 0
                    assert prot(base, 3 * PAGE, mmap.PROT_READ) == 0
                    if phase: assert prot(base + 5 * PAGE, 3 * PAGE, mmap.PROT_READ) == 0
                    if not phase or op or damage: assert prot(up, PAGE, mmap.PROT_READ) == 0
                    rc = C.c_int32(fn(qp, len(q), rp, PLAN, up, PAGE)).value
                    assert rc == (-5 if damage else 0), rc
                    if not phase or op or damage: assert C.string_at(up, PAGE) == page
                    if phase: assert C.string_at(rp, PLAN) == plan
                os._exit(0)
            except BaseException:
                os._exit(1)
        _, status = os.waitpid(pid, 0)
        assert status == 0, ('protected', op, phase, damage, status)
        runs += 1
    return runs


def linux_oracle(specs):
    """Use raw x86-64 syscall numbers and an actually inaccessible adjacent page."""
    assert os.uname().machine == 'x86_64'
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    observations = []
    with mmap.mmap(-1, 3 * PAGE, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
        raw = C.addressof(C.c_char.from_buffer(mapping))
        base = raw + PAGE
        assert libc.mprotect(raw, PAGE, 0) == 0
        assert libc.mprotect(raw + 2 * PAGE, PAGE, 0) == 0
        for spec in specs:
            if not spec.get('oracle', True):
                continue
            model = initial(spec)
            original = model.encode()
            size, contents = model.inodes[0][1:]
            page, pointer, count = materialize(spec, base)
            expected, expected_page = operate(model, spec['op'], spec.get('fd', 0), page,
                                              pointer, count, base)
            seed = os.memfd_create('hia-iovec-oracle', os.MFD_CLOEXEC)
            os.write(seed, contents[:size])
            flags = spec.get('mode', 3) - 1
            if flags == 2: flags = os.O_RDWR
            if spec.get('flags'): flags |= os.O_APPEND
            fd = os.open(f'/proc/self/fd/{seed}', flags)
            os.close(seed)
            try:
                os.lseek(fd, spec.get('cursor', 0), os.SEEK_SET)
                requested = spec.get('fd', 0) & U64
                actual_fd = fd | (requested & 0xffffffff00000000) if requested & 0xffffffff == 0 else -1
                C.memmove(base, page, PAGE)
                C.set_errno(0)
                result = libc.syscall(C.c_long(19 + spec['op']), C.c_long(actual_fd),
                    C.c_void_p(pointer), C.c_ulong(count & U64))
                result = -C.get_errno() if result == -1 else result
                after_cursor = os.lseek(fd, 0, os.SEEK_CUR)
                with open(f'/proc/self/fd/{fd}', 'rb') as file:
                    after_file = file.read()
                after_page = C.string_at(base, PAGE)
                expected_cursor = model.ofds[0][2]
                expected_file = bytes(model.inodes[0][2][:model.inodes[0][1]])
                assert (result, after_cursor, after_file, after_page) == (
                    expected, expected_cursor, expected_file, expected_page), (
                    'Linux mismatch', spec['name'], result, expected, after_cursor,
                    expected_cursor, len(after_file), len(expected_file))
                observations.append({'name': spec['name'], 'result': result,
                    'cursor': after_cursor, 'file_sha256': sha(after_file),
                    'user_sha256': sha(after_page), 'whole_page_and_file_equal': True})
            finally:
                os.close(fd)
        assert libc.mprotect(raw, 3 * PAGE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    return {'kernel': ' '.join(os.uname()), 'syscalls': [19, 20],
            'actual_prot_none_guard_pages': True, 'file_type': 'memfd/tmpfs',
            'executions': observations,
            'bounded_only_excluded': [s['name'] for s in specs if not s.get('oracle', True)]}


def main(compiler, output):
    compiler = str(Path(compiler).resolve())
    assert sha(Path(compiler).read_bytes()) == LOCK
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=True)
    paths = ['src/vfs_iovec.hepta', 'src/vfs_open_owner.hepta', 'src/vfs_ram_file.hepta',
             'tests/vfs_iovec_model.py', 'tests/test_vfs_iovec_native.py',
             'tests/test_guest_open_native.py', 'tests/test_guest_pio_native.py',
             'tests/test_guest_io_native.py', 'tests/build_guest_fcntl.py',
             'compatibility/linux-source-lock.json']
    frozen = {p: sha((ROOT / p).read_bytes()) for p in paths}
    report = {'status': 'FAIL', 'full_linux_acceptance': 'HOLD', 'inputs': frozen,
              'compiler_sha256': LOCK}
    report_path = output / 'report.json'
    def save():
        temporary = report_path.with_suffix('.tmp')
        temporary.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        temporary.replace(report_path)
    save()
    funcs, records = {}, {}
    for name, source in (('iov', 'vfs_iovec'), ('owner', 'vfs_open_owner'), ('ram', 'vfs_ram_file')):
        funcs[name], records[name] = compile_subject(compiler, ROOT / 'src' / (source + '.hepta'), output / name)
    report['objects'] = records
    specs = cases()
    observed = []
    report['directed_native'] = campaign(funcs, specs, observed)
    report['random_native'] = campaign(funcs, random_cases())
    report['observations'] = observed
    save()
    report['linux_oracle'] = linux_oracle(specs)
    save()
    report['corruptions_and_shapes'] = corruption_campaign(funcs['iov'])
    report['protected_processes'] = protected_campaign(funcs['iov'])
    save()
    mutations = {
        'discard-positive-prefix': (b'select(fault_positive,fault_marked,fault_fault)', b'select(fault_positive,fault_fault,fault_fault)'),
        'negative-length-admitted': (b'compare.le(signed_length,signed_max)', b'compare.eq(signed_length,signed_length)'),
        'clamp-multi-before-range': (b'select(check_single,check_capped,check_length)', b'select(check_single,check_capped,check_capped)'),
        'omit-gather-byte': (b'buffer.load(byte_u,byte_at)', b'const() {"value":0}'),
        'omit-scatter-byte': (b'  _ = buffer.store(byte_u,byte_du,byte_octet)\n', b''),
        'skip-plan-byte-binding': (b'compare.eq(compare_actual,compare_value)', b'compare.eq(compare_actual,compare_actual)'),
    }
    source = (ROOT / 'src/vfs_iovec.hepta').read_bytes()
    controls = {}
    for name, (old, new) in mutations.items():
        assert source.count(old) == 1, (name, source.count(old))
        path = output / f'{name}.hepta'; path.write_bytes(source.replace(old, new))
        fn, record = compile_subject(compiler, path, output / name)
        assert record['native_text_sha256'] != records['iov']['native_text_sha256']
        try:
            if name == 'skip-plan-byte-binding':
                corruption_campaign(fn)
            else:
                campaign({**funcs, 'iov': fn}, specs)
        except AssertionError as failure:
            controls[name] = {'detected': True, 'failure': str(failure), **record}
        else:
            raise AssertionError(('undetected compiled mutation', name))
    report['compiled_controls'] = controls
    assert all(sha((ROOT / path).read_bytes()) == digest for path, digest in frozen.items())
    report['status'] = 'PASS'
    save()
    print(json.dumps({'status': 'PASS', 'directed': report['directed_native'],
        'random': report['random_native'], 'linux': len(report['linux_oracle']['executions']),
        'corruptions': report['corruptions_and_shapes'], 'guards': report['protected_processes'],
        'mutants': len(controls)}))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: test_vfs_iovec_native.py COMPILER OUTPUT')
    main(*sys.argv[1:])
