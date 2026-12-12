#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check all five native init pages against independent ELF byte projection.

Runtime mode executes the actual admitted ordinary graph. Development mode
admits the same coordinator and unchanged fill provider as a two-object graph.
Neither mode substitutes for the separately observed PC/Q35 boot campaign.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
import mmap
import os
from pathlib import Path
import random
import resource
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native page qualification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_elf_pages_support as support
import test_elf64_page_plan as plan_oracle
import test_elf64_page_fill as fill_oracle
import test_elf64_load_segments as admission_oracle
from hia_link_scalar_support import elf

SELECTORS = ((0, 0), (1, 0), (1, 1), (1, 2), (1, 3))
PAGE_BYTES, WORK_BYTES = 20480, 488
sha, identity = support.sha, support.identity


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def image(code_bytes=512, data_bytes=1024, *, seed=0, total=None):
    """Produce ELF bytes from its UAPI layout, independently of the subject."""
    if total is None:
        total = max(4096 + data_bytes, 176)
    result = bytearray(random.Random(seed).randbytes(total))
    result[:16] = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH', result, 16,
        2, 62, 1, 0x40000000 + code_bytes - 1, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    struct.pack_into('<IIQQQQQQ', result, 64,
        1, 5, 0, 0x40000000, 0x40000000, code_bytes, 4096, 4096)
    struct.pack_into('<IIQQQQQQ', result, 120,
        1, 6, 4096, 0x40004000, 0x40004000, data_bytes, 16384, 4096)
    return bytes(result)


def expected(envelope, pages, work, *, fill_failure=None):
    if not 216 <= len(envelope) <= 65576 or len(pages) != PAGE_BYTES or len(work) != WORK_BYTES:
        return 64, envelope, pages, work
    if any(work):
        return 65, envelope, pages, work
    output, materialized = bytearray(work), bytearray(pages)
    original_image = envelope[40:]
    output[:80] = b''.join(words(*selector) for selector in SELECTORS)
    summary = [1, 1, 0, 0, 0, 0]
    plans = []
    for index, selector in enumerate(SELECTORS):
        status, plan = plan_oracle.oracle(original_image, words(*selector))
        struct.pack_into('<Q', output, 280 + index * 8, status)
        summary[2:4] = [index, index + 1]
        summary[5] = status
        if plan is not None:
            output[80 + index * 40:120 + index * 40] = plan
            plans.append(plan)
        if status:
            output[440:] = words(*summary)
            return status, envelope, bytes(materialized), bytes(output)
    for index, plan in enumerate(plans):
        envelope = plan + original_image
        prior = bytes(materialized[index * 4096:(index + 1) * 4096])
        status, receipt, page = fill_oracle.reference(envelope, bytes(16), prior)
        if fill_failure == index:
            status, receipt, page = 4, bytes(16), prior
        materialized[index * 4096:(index + 1) * 4096] = page
        output[320 + index * 16:336 + index * 16] = receipt
        struct.pack_into('<Q', output, 400 + index * 8, status)
        summary[1:3] = [2, index]
        summary[4] = index + 1
        summary[5] = 16 + status if status else 0
        if status:
            output[440:] = words(*summary)
            return 16 + status, envelope, bytes(materialized), bytes(output)
    summary[1:3] = [3, 5]
    output[440:] = words(*summary)
    return 0, envelope, bytes(materialized), bytes(output)


class Buffer:
    def __init__(self, payload, tag):
        self.before = bytes([tag]) * 32 + payload + bytes([tag + 8]) * 32
        self.owner = C.create_string_buffer(self.before, len(self.before))
        self.pointer = C.addressof(self.owner) + 32
        self.length = len(payload)

    def observed(self):
        raw = self.owner.raw
        assert raw[:32] == self.before[:32] and raw[-32:] == self.before[-32:]
        return raw[32:-32]


def load(path, symbol=support.EXPORT):
    path = Path(path).resolve()
    library = C.CDLL(str(path))
    function = getattr(library, symbol)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    function.library = library
    parsed = elf(path.read_bytes())
    text = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][symbol]['value']
    assert C.string_at(base + text['address'], text['size']) == text['data']
    function.loaded_text = base + text['address'], text['data']
    return function


def execute(function, envelope, pages, work):
    roots = [Buffer(value, 0x51 + index) for index, value in enumerate((envelope, pages, work))]
    ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.before)) for root in roots)
    assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    arguments = [item for root in roots for item in (root.pointer, root.length)]
    code = int(function(*arguments))
    observed = tuple(root.observed() for root in roots)
    assert observed[0][40:] == envelope[40:], 'immutable ELF payload changed'
    assert C.string_at(function.loaded_text[0], len(function.loaded_text[1])) == function.loaded_text[1]
    return (code, *observed), ranges


def refusal_fill_source(index):
    """A separately marked native provider control refuses one selected page."""
    original = support.FILL_SOURCE.read_bytes().split(b'\n', 1)[1]
    body = original.replace(b'fn elf64_page_fill(', b'fn control_actual_fill(', 1)
    offset, page = (0, 0) if index == 0 else (4096, index - 1)
    wrapper = f'''hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf
exports(native_disk_exec_fill)
fn native_disk_exec_fill(envelope:readbuf,receipt:mutbuf,page:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(envelope:readbuf,receipt:mutbuf,page:mutbuf)
  off_at:usize = const() {{"value":0}}
  index_at:usize = const() {{"value":32}}
  offset:u64 = call(envelope,off_at) {{"function":"read64"}}
  index:u64 = call(envelope,index_at) {{"function":"read64"}}
  wanted_offset:u64 = const() {{"value":{offset}}}
  wanted_index:u64 = const() {{"value":{page}}}
  offset_equal:bool = compare.eq(offset,wanted_offset)
  index_equal:bool = compare.eq(index,wanted_index)
  stop:bool = bool.and(offset_equal,index_equal)
  branch stop refuse() forward(envelope,receipt,page)
block refuse()
  error:u32 = const() {{"value":4}}
  ret(error)
block forward(e:readbuf,r:mutbuf,p:mutbuf)
  result:u32 = call(e,r,p) {{"function":"control_actual_fill"}}
  ret(result)
end
'''.encode()
    return wrapper + body


def protection_cases(function):
    """Keep image pages read-only and surround the mutable prefix with guards."""
    if sys.platform != 'linux':
        raise RuntimeError('Protected native qualification requires Linux mmap/mprotect/fork')
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    records = []
    for label, corrupt, busy, shape in (
        ('read-only-payload-success', False, False, False),
        ('read-only-payload-plan-refusal', True, False, False),
        ('all-read-only-busy-refusal', False, True, False),
        ('all-read-only-shape-refusal', False, False, True),
    ):
        pid = os.fork()
        if pid == 0:
            try:
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                content = bytearray(image(data_bytes=16384))
                if corrupt:
                    content[0] ^= 1
                envelope = bytes(40) + bytes(content)
                page_data = bytes([0x9d]) * PAGE_BYTES
                work_data = bytearray(WORK_BYTES)
                if busy:
                    work_data[487] = 1
                desired = expected(envelope, page_data, bytes(work_data))
                if shape:
                    desired = (64, envelope, page_data, bytes(work_data))
                maps, pointers, spans = [], [], []
                for index, value in enumerate((envelope, page_data, bytes(work_data))):
                    offset = 4096 - 40 if index == 0 else 4096
                    end = offset + len(value)
                    size = ((end + 4095) // 4096 + 1) * 4096
                    mapping = mmap.mmap(-1, size, prot=mmap.PROT_READ | mmap.PROT_WRITE)
                    address = C.addressof(C.c_char.from_buffer(mapping))
                    C.memmove(address + offset, value, len(value))
                    maps.append(mapping); pointers.append(address + offset); spans.append((address, size))
                    assert libc.mprotect(address + size - 4096, 4096, 0) == 0
                    if index == 0:
                        assert libc.mprotect(address + 4096, ((len(content) + 4095) // 4096) * 4096, mmap.PROT_READ) == 0
                    if busy or shape:
                        assert libc.mprotect(address, size - 4096, mmap.PROT_READ) == 0
                lengths = [len(envelope), PAGE_BYTES, WORK_BYTES - int(shape)]
                result = int(function(*(item for pair in zip(pointers, lengths) for item in pair)))
                observed = tuple(C.string_at(pointer, len(value)) for pointer, value in
                                 zip(pointers, (envelope, page_data, work_data)))
                assert (result, *observed) == desired
                os._exit(0)
            except BaseException:
                os._exit(7)
        _, status = os.waitpid(pid, 0)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (label, status)
        records.append(dict(label=label, exit_status=0, native_call=True))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--runtime-report', type=Path)
    mode.add_argument('--disjoint-compiler-dir', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-elf-pages-host.v1', status='FAIL',
        full_linux_acceptance='HOLD', actual_guest_executions=0, native_calls=0,
        accepted_calls=0, refusal_calls=0, complete_root_bytes_compared=0, cases=[])
    save = lambda: (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        sources = support.source_paths() | {Path(__file__).resolve(),
            Path(plan_oracle.__file__).resolve(), Path(fill_oracle.__file__).resolve(),
            Path(admission_oracle.__file__).resolve()}
        frozen = {str(path.relative_to(ROOT)): identity(path) for path in sorted(sources)}
        for name, row in frozen.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == row['sha256']
        report.update(source_inputs=frozen, abi=support.binding())
        if args.runtime_report:
            import build_disk_init_runtime as runtime
            built = runtime.verify_runtime(args.runtime_report.resolve())
            graph = built['native']['ordinary_graph']
            library_path = Path(graph['linked']['path'])
            compilers = built['native']['compiler_identities']
            disjoint_dir = Path(compilers['disjoint']['path']).parent
            views_dir = Path(compilers['views']['path']).parent
            core_compiler = Path(compilers['core']['path'])
            report.update(runtime_report=identity(args.runtime_report.resolve()),
                actual_runtime_graph=True, native_graph=graph,
                runtime_image=identity(built['executable']['image']['path']))
        else:
            if args.views_compiler_dir is None or args.core_compiler is None:
                parser.error('development requires --views-compiler-dir and --core-compiler')
            disjoint_dir, views_dir, core_compiler = args.disjoint_compiler_dir, args.views_compiler_dir, args.core_compiler
            native = support.build_development(output / 'native', disjoint_dir, views_dir, core_compiler)
            library_path = Path(native['graph']['linked']['path'])
            report.update(native_build=native, actual_runtime_graph=False)
        function = load(library_path)
        rng = random.Random(0x4849415041474553)
        retained = {}
        (output / 'roots').mkdir()

        def retain(value):
            digest = sha(value)
            if digest not in retained:
                path = Path('roots') / (digest + '.bin.gz')
                (output / path).write_bytes(gzip.compress(value, mtime=0))
                retained[digest] = dict(path=path.as_posix(), bytes=len(value), sha256=digest)
            assert retained[digest]['bytes'] == len(value)
            return retained[digest]

        initial_pages = rng.randbytes(PAGE_BYTES)
        initial_prefix = rng.randbytes(40)
        with gzip.open(output / 'calls.jsonl.gz', 'wt', encoding='utf-8') as trace:
            def check(label, content, *, prefix=None, pages=None, work=None,
                      selected_function=None, fill_failure=None):
                envelope = (initial_prefix if prefix is None else prefix) + content
                if pages is None: pages = initial_pages
                if work is None: work = bytes(WORK_BYTES)
                subject = function if selected_function is None else selected_function
                desired = expected(envelope, pages, work, fill_failure=fill_failure)
                observed, ranges = execute(subject, envelope, pages, work)
                assert observed == desired, (label, observed[0], desired[0],
                    [sha(value) for value in observed[1:]], [sha(value) for value in desired[1:]])
                if desired[0] in (64, 65):
                    assert observed[1:] == (envelope, pages, work)
                if 1 <= desired[0] <= 7:
                    assert observed[1] == envelope and observed[2] == pages
                row = dict(label=label, status=observed[0], lengths=list(map(len, (envelope, pages, work))),
                    input_sha256=[sha(value) for value in (envelope, pages, work)],
                    output_sha256=[sha(value) for value in observed[1:]], provider_control=fill_failure)
                trace.write(json.dumps(dict(row, before=[retain(value) for value in (envelope, pages, work)],
                    after=[retain(value) for value in observed[1:]], allocation_ranges=ranges), sort_keys=True) + '\n')
                report['cases'].append(row); report['native_calls'] += 1
                report['accepted_calls' if observed[0] == 0 else 'refusal_calls'] += 1
                report['complete_root_bytes_compared'] += sum(map(len, observed[1:]))
                return observed

            for code_bytes in (176, 177, 512, 4095, 4096):
                for data_bytes in (0, 1, 4095, 4096, 4097, 8191, 8192, 12287, 12288, 12289, 16383, 16384):
                    content = image(code_bytes, data_bytes, seed=code_bytes + data_bytes)
                    assert admission_oracle.reference(content) == 0
                    check(f'file-bss-boundary-{code_bytes}-{data_bytes}', content)
            for index in range(80):
                code_bytes, data_bytes = rng.randrange(176, 4097), rng.randrange(16385)
                content = image(code_bytes, data_bytes, seed=rng.getrandbits(64))
                assert admission_oracle.reference(content) == 0
                check(f'random-valid-{index}', content)
            base = image()
            check('maximum-envelope', image(total=65536))
            for index in range(WORK_BYTES):
                work = bytearray(WORK_BYTES); work[index] = 1 << (index % 8)
                check(f'nonempty-work-byte-{index}', base, work=bytes(work))
            for size in (0, 1, 39, 40, 41, 215, 65577):
                # The envelope shape check is required before any dereference.
                envelope = bytes(size)
                observed, _ = execute(function, envelope, bytes(PAGE_BYTES), bytes(WORK_BYTES))
                assert observed == (64, envelope, bytes(PAGE_BYTES), bytes(WORK_BYTES))
                report['cases'].append(dict(label=f'envelope-shape-{size}', status=64))
                report['native_calls'] += 1; report['refusal_calls'] += 1
                report['complete_root_bytes_compared'] += size + PAGE_BYTES + WORK_BYTES
                trace.write(json.dumps(dict(label=f'envelope-shape-{size}', status=64,
                    before=[retain(v) for v in (envelope,bytes(PAGE_BYTES),bytes(WORK_BYTES))],
                    after=[retain(v) for v in observed[1:]])) + '\n')
            for size in (0, 1, 20479, 20481):
                check(f'page-shape-{size}', base, pages=bytes(size))
            for size in (0, 1, 487, 489):
                check(f'work-shape-{size}', base, work=bytes(size))
            for index in range(176):
                altered = bytearray(base); altered[index] ^= 0x81
                check(f'header-byte-{index}', bytes(altered))
            # Late plan failure must retain earlier plans yet preserve every page.
            for count in range(4):
                altered = bytearray(image(data_bytes=0))
                struct.pack_into('<Q', altered, 160, count * 4096)
                check(f'late-plan-page-{count}', bytes(altered))
            for index in range(5):
                controlled = support.build_development(output / f'fill-refusal-{index}',
                    disjoint_dir, views_dir, core_compiler, fill_source=refusal_fill_source(index))
                control = load(controlled['graph']['linked']['path'])
                row = check(f'fill-provider-refusal-{index}', image(data_bytes=16384),
                    selected_function=control, fill_failure=index)
                assert row[0] == 20
            result = check('replay-initial', image(data_bytes=16384))
            check('replay-refused', result[1][40:], prefix=result[1][:40], pages=result[2], work=result[3])

        report['protection_cases'] = protection_cases(function)
        report['protected_native_calls'] = len(report['protection_cases'])
        report['retained_provider_public_calls'] = 0
        public = load(library_path, support.PLAN_EXPORT)
        for content in (image(), image(data_bytes=16384), b'bad' + bytes(173)):
            for selector in (words(0,0), words(1,0), words(1,3), words(1,4), words(2,0), words(0,(1<<64)-1)):
                native_buffers = [Buffer(v, 0x61+i) for i,v in enumerate((content, selector, bytes([0xd3])*40))]
                expected_status, expected_plan = plan_oracle.oracle(content, selector)
                result = int(public(*(item for b in native_buffers for item in (b.pointer,b.length))))
                observed = tuple(b.observed() for b in native_buffers)
                assert result == expected_status
                assert observed == (content, selector, bytes([0xd3])*40 if expected_plan is None else expected_plan)
                report['retained_provider_public_calls'] += 1
        assert C.string_at(function.loaded_text[0], len(function.loaded_text[1])) == function.loaded_text[1]
        for row in retained.values():
            value = gzip.decompress((output / row['path']).read_bytes())
            assert len(value) == row['bytes'] and sha(value) == row['sha256']
        report.update(retained_root_files=len(retained),
            retained_unique_root_bytes=sum(row['bytes'] for row in retained.values()),
            all_retained_root_bytes_reread=True)
        for name, row in frozen.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        if args.runtime_report:
            runtime.verify_runtime(args.runtime_report.resolve())
        report.update(status='PASS', all_five_pages_compared=True, full_work_bytes_compared=True,
            full_immutable_payload_compared=True, all_six_summary_words_compared=True,
            all_guard_bytes_unchanged=True, source_and_loaded_text_reread=True,
            partial_publication_refusals_checked=True, atomic_loader_transaction=False)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({key:report[key] for key in ('status','native_calls','accepted_calls',
        'refusal_calls','protected_native_calls','retained_provider_public_calls','complete_root_bytes_compared')}, sort_keys=True))


if __name__ == '__main__':
    main()
