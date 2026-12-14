#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify initial ELF-page orchestration and unconditional summary publication."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Pages-start tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_pages_start_build_support as native
import test_disk_init_elf_pages as provider_model
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (512, 66792, 20480)
COUNTS = (0, 1, MASK - 1, MASK)
DOUBLE = ROOT / 'tests/fixtures/disk_init_pages_start_double.c'
sha, identity = native.sha, native.identity


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def put(raw, at, value):
    struct.pack_into('<Q', raw, at, value & MASK)


class Root:
    def __init__(self, raw):
        self.owner = C.create_string_buffer(self.guarded(raw), len(raw) + 64)
        self.pointer = C.addressof(self.owner) + 32

    @staticmethod
    def guarded(raw):
        return b'\x69' * 32 + bytes(raw) + b'\xb7' * 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
        return raw[32:-32]


def admitted(before, lengths):
    return tuple(lengths) == SIZES and word(before[0], 160) <= 65536


def prediction(before, lengths, config=None, addresses=None):
    """Compose unchanged plan/fill models with the coordinator's state contract."""
    runtime, late, pages = map(bytearray, before)
    if not admitted(before, lengths):
        return MASK - 21, list(map(bytes, before)), [0] * 24 if config is not None else None
    file_bytes = word(runtime, 160)
    envelope_bytes = file_bytes + 40
    old_status = word(late, 760)
    put(runtime, 16, 8)
    put(late, 752, word(late, 752) + 1)
    observations = None
    if config is None:
        status, envelope, new_pages, work = provider_model.expected(
            bytes(late[1216:1216 + envelope_bytes]), bytes(pages), bytes(late[160:648]))
        assert len(envelope) == envelope_bytes and len(new_pages) == 20480 and len(work) == 488
        late[1216:1216 + envelope_bytes] = envelope
        late[160:648] = work
        pages[:] = new_pages
    else:
        status, payload = config
        assert 0 <= status < 1 << 32 and addresses is not None and len(addresses) == 3
        observations = [1, 0, 8, word(late, 752), old_status, file_bytes,
                        word(runtime, 80), word(runtime, 88), word(runtime, 208),
                        envelope_bytes, 20480, 488, word(late, 624), word(late, 632),
                        word(late, 616), word(late, 1216), word(late, 160), word(pages, 0),
                        addresses[1] + 1216, addresses[1] + 160, addresses[2], status,
                        addresses[0], addresses[1]]
        put(late, 1216, payload)
        late[1216 + envelope_bytes - 1] ^= 0x5c
        put(late, 160, payload ^ 0x123456789abcdef0)
        put(late, 624, payload + 1)
        put(late, 632, payload + 2)
        put(late, 616, payload + 3)
        put(late, 640, status)
        put(pages, 0, payload ^ 0x8877665544332211)
        pages[20479] ^= 0x81
    put(late, 760, status)
    for source, target in ((624, 80), (632, 88), (616, 208)):
        put(runtime, target, word(late, source))
    return status, list(map(bytes, (runtime, late, pages))), observations


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 3
    function.restype = C.c_uint64
    parsed = native.elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def configure_double(library):
    library.configure.argtypes = [C.c_void_p] * 3 + [C.c_uint32, C.c_uint64]
    library.configure.restype = None
    library.observations.argtypes = []
    library.observations.restype = C.c_void_p


def source_paths():
    paths = {Path(__file__).resolve(), DOUBLE, *native.own_source_paths()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def verify_saved(path):
    """Replay observations without native execution or additional call credit."""
    cases = real = controlled = original_admitted = controlled_observed = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            before_guarded = [bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 3
            before = [raw[32:-32] for raw in before_guarded]
            assert tuple(map(len, before)) == SIZES
            for raw, size in zip(before_guarded + after_guarded, SIZES * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            expected_status, expected, expected_observations = prediction(
                before, row['lengths'], row['configuration'], row['addresses'])
            assert row['actual'] == expected_status
            assert after_guarded == [Root.guarded(raw) for raw in expected]
            assert row['observations'] == expected_observations
            assert all(a[1] <= b[0] for a, b in zip(row['allocation_ranges'], row['allocation_ranges'][1:]))
            reached = admitted(before, row['lengths'])
            assert row['provider_calls_expected'] == int(reached)
            cases += 1
            real += row['configuration'] is None
            controlled += row['configuration'] is not None
            original_admitted += reached and row['configuration'] is None
            controlled_observed += row['observations'][0] if row['configuration'] is not None else 0
    return dict(cases=cases, original_graph_coordinator_calls=real,
                controlled_graph_coordinator_calls=controlled,
                original_provider_admitted_calls=original_admitted,
                observed_controlled_import_calls=controlled_observed,
                complete_guarded_roots_replayed=True, native_calls_added=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-pages-start-host.v1', status='FAIL',
                  output=str(output), runtime_qualified=False, guest_executions=0,
                  full_linux_acceptance='HOLD', attempted_real_calls=0,
                  attempted_controlled_calls=0, compiled_control_calls=0, cases=[])
    trace = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        report['original_provider_export'] = native.PROVIDER
        report['provider_call_scope'] = 'top-level ELF-pages import only; nested plan/fill calls not counted'
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        report['source_inputs'] = inputs
        tools = {}
        for name in ('cc', 'ld', 'nm'):
            path = shutil.which(name)
            assert path is not None, name
            tools[name] = identity(Path(path).resolve())
        tools['python'] = identity(Path(sys.executable).resolve())
        report['tools'] = tools
        commands = []
        report['commands'] = commands
        def command(argv, *, pass_fds=()):
            argv = list(map(str, argv))
            run = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=pass_fds)
            at = len(commands)
            stdout = output / f'command-{at}.stdout'
            stderr = output / f'command-{at}.stderr'
            stdout.write_bytes(run.stdout)
            stderr.write_bytes(run.stderr)
            commands.append(dict(argv=argv, returncode=run.returncode,
                                 stdout=identity(stdout), stderr=identity(stderr)))
            assert run.returncode == 0 and not run.stderr, commands[-1]
            return run.stdout
        double_object = output / 'provider-observer.o'
        command([tools['cc']['path'], '-O2', '-fPIC', '-ffreestanding', '-fno-builtin',
                 '-fno-stack-protector', '-Wall', '-Wextra', '-Werror',
                 '-c', DOUBLE, '-o', double_object])
        double_hash = sha(double_object.read_bytes())
        def link_control(caller, destination):
            paths = [Path(caller), double_object]
            hashes = [sha(paths[0].read_bytes()), double_hash]
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            return identity(destination)
        controlled_path = output / 'controlled-import.so'
        report['controlled_library'] = link_control(built['caller']['path'], controlled_path)
        report['controlled_import_kind'] = 'host-only C observer; no original-provider execution credit'
        library, function, reread = load_function(built['shared_library']['path'])
        double, controlled, reread_double = load_function(controlled_path)
        configure_double(double)
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        def initial(label, *, content=None, file_bytes=None, work=None, count=0, previous_status=MASK):
            if content is None:
                content = provider_model.image()
            content = bytes(content)
            assert len(content) <= 65536
            if file_bytes is None:
                file_bytes = len(content)
            work = bytes(488) if work is None else bytes(work)
            assert len(work) == 488
            data = hashlib.shake_256(seed + label.encode()).digest(sum(SIZES))
            runtime = bytearray(data[:512])
            late = bytearray(data[512:512 + 66792])
            pages = data[512 + 66792:]
            late[1256:1256 + len(content)] = content
            late[160:648] = work
            put(runtime, 160, file_bytes)
            put(late, 752, count)
            put(late, 760, previous_status)
            return [bytes(runtime), bytes(late), bytes(pages)]
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb', mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(label, before, *, lengths=SIZES, config=None, chosen=None, observer=None,
                    expect_difference=False):
            roots = [Root(raw) for raw in before]
            addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
            expected_status, expected, expected_observations = prediction(before, lengths, config, addresses)
            call = function if config is None else controlled
            observer = double if config is not None and observer is None else observer
            if chosen is not None:
                call = chosen
            if config is not None:
                observer.configure(*addresses, *config)
            before_guarded = [root.owner.raw for root in roots]
            attempt = dict(name=label, lengths=list(lengths), configuration=config,
                           expected_result=expected_status, compiled_control=expect_difference)
            journal(dict(attempt, stage='before_call'))
            result = int(call(*(value for root, size in zip(roots, lengths, strict=True)
                                for value in (root.pointer, size))))
            after_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='returned', actual=result,
                         output_sha256=[sha(raw) for raw in after_guarded]))
            actual = [root.read() for root in roots]
            observations = (list(struct.unpack('<24Q', C.string_at(observer.observations(), 192)))
                            if config is not None else None)
            equal = result == expected_status and actual == expected and observations == expected_observations
            if expect_difference:
                assert not equal, (label, 'compiled wrong coordinator escaped the oracle')
                report['compiled_control_calls'] += 1
                return dict(name=label, detected=True, actual=result, expected=expected_status,
                            actual_root_sha256=[sha(raw) for raw in actual],
                            expected_root_sha256=[sha(raw) for raw in expected],
                            observations=observations, expected_observations=expected_observations,
                            guards_unchanged=True)
            assert equal, (label, result, expected_status,
                           [i for i, (a, b) in enumerate(zip(actual, expected)) if a != b],
                           observations, expected_observations)
            if config is None:
                assert actual[1][1256:] == before[1][1256:], 'original immutable ELF payload or tail changed'
            reached = int(admitted(before, lengths))
            row = dict(name=label, lengths=list(lengths), configuration=config, addresses=addresses,
                       allocation_ranges=ranges, actual=result, observations=observations,
                       provider_calls_expected=reached,
                       before_guarded_hex=[raw.hex() for raw in before_guarded],
                       after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode())
            trace.flush()
            report['cases'].append(dict(name=label, result=result,
                                       provider='original-HIA' if config is None else 'controlled-C-import',
                                       provider_calls_expected=reached, lengths=list(lengths),
                                       complete_root_bytes_compared=sum(SIZES), guard_bytes_compared=192))
            return actual
        valid_cases = 0
        for code_bytes in (176, 512, 4096):
            for data_bytes in (0, 1, 4095, 4096, 4097, 16384):
                name = f'real-file-bss-{code_bytes}-{data_bytes}'
                content = provider_model.image(code_bytes, data_bytes, seed=code_bytes + data_bytes)
                assert provider_model.admission_oracle.reference(content) == 0
                before = initial(name, content=content, count=COUNTS[valid_cases % 4])
                assert prediction(before, SIZES)[0] == 0
                report['attempted_real_calls'] += 1
                execute(name, before)
                valid_cases += 1
        before = initial('real-maximum-file', content=provider_model.image(total=65536), count=MASK)
        assert prediction(before, SIZES)[0] == 0
        report['attempted_real_calls'] += 1
        execute('real-maximum-file', before)
        small_sizes = (0, 1, 39, 40, 175, 176, 177, 4095)
        for size in small_sizes:
            name = f'real-small-file-{size}'
            content = provider_model.image(data_bytes=0)[:size]
            work = hashlib.shake_256(seed + name.encode()).digest(488) if size < 176 else bytes(488)
            before = initial(name, content=content, work=work, count=MASK)
            if size < 176:
                assert prediction(before, SIZES)[0] == 64
            report['attempted_real_calls'] += 1
            execute(name, before)
        dirty_offsets = (0, 79, 80, 279, 280, 319, 320, 399, 400, 439, 440, 456, 464, 472, 487)
        for at in dirty_offsets:
            name = f'real-busy-work-{at}'
            work = bytearray(488)
            work[at] = 1 << (at % 8)
            before = initial(name, work=work, count=COUNTS[at % 4])
            assert prediction(before, SIZES)[0] == 65
            report['attempted_real_calls'] += 1
            execute(name, before)
        header_offsets = (0, 4, 16, 18, 24, 32, 54, 56, 64, 72, 96, 104, 112, 120, 128, 152, 160, 168)
        for at in header_offsets:
            name = f'real-header-{at}'
            content = bytearray(provider_model.image())
            content[at] ^= 0x81
            before = initial(name, content=content, count=COUNTS[at % 4])
            report['attempted_real_calls'] += 1
            execute(name, before)
        for index in range(4):
            name = f'real-late-plan-refusal-{index}'
            content = bytearray(provider_model.image(data_bytes=0))
            put(content, 160, index * 4096)
            before = initial(name, content=content, count=COUNTS[index])
            report['attempted_real_calls'] += 1
            execute(name, before)
        before = initial('real-replay-first', content=provider_model.image(data_bytes=16384))
        assert prediction(before, SIZES)[0] == 0
        report['attempted_real_calls'] += 1
        after = execute('real-replay-first', before)
        assert prediction(after, SIZES)[0] == 65
        report['attempted_real_calls'] += 1
        execute('real-replay-refused', after)
        statuses = (0, 1, 4, 20, 64, 65, 1 << 31, (1 << 32) - 1)
        for status in statuses:
            for count in COUNTS:
                for size in (0, 65536):
                    name = f'controlled-{status}-{count}-{size}'
                    work = hashlib.shake_256(seed + name.encode()).digest(488)
                    before = initial(name, file_bytes=size, work=work, count=count,
                                     previous_status=0 if count == 0 else 0xfedcba9876543210)
                    report['attempted_controlled_calls'] += 1
                    execute(name, before, config=(status, 0x800000010000002a))
        shape_rows = []
        for root, required in enumerate(SIZES):
            for size in (0, 1, required - 1, required + 1, MASK):
                lengths = list(SIZES)
                lengths[root] = size
                shape_rows.append((f'{root}-{size}', tuple(lengths)))
        shape_rows.append(('all', (0, 0, 0)))
        for label, lengths in shape_rows:
            for use_double in (False, True):
                name = f'{"controlled" if use_double else "real"}-shape-{label}'
                config = (0, MASK) if use_double else None
                report['attempted_controlled_calls' if use_double else 'attempted_real_calls'] += 1
                execute(name, initial(name, count=MASK), lengths=lengths, config=config)
        oversized = (65537, 65575, 65576, 1 << 32, 1 << 63, MASK - 39, MASK - 1, MASK)
        for size in oversized:
            for use_double in (False, True):
                name = f'{"controlled" if use_double else "real"}-oversize-{size}'
                config = (0, MASK) if use_double else None
                before = initial(name, file_bytes=size, count=MASK)
                assert prediction(before, SIZES, config, (1, 2, 3))[0] == MASK - 21
                report['attempted_controlled_calls' if use_double else 'attempted_real_calls'] += 1
                execute(name, before, config=config)
        assert valid_cases == 18 and len(shape_rows) == 16 and len(oversized) == 8
        assert (report['attempted_real_calls'], report['attempted_controlled_calls']) == (90, 88)
        trace.close()
        trace = None
        source = native.SOURCE.read_bytes()
        controls = [
            ('phase', b'  phase:u64 = const() {"value":8}',
             b'  phase:u64 = const() {"value":7}', 0, 512),
            ('counter', b'  one:u64 = const() {"value":1}',
             b'  one:u64 = const() {"value":0}', 0, 512),
            ('counter-offset', b'  count_at:usize = const() {"value":752}',
             b'  count_at:usize = const() {"value":744}', 0, 512),
            ('status-offset', b'  status_at:usize = const() {"value":760}',
             b'  status_at:usize = const() {"value":744}', 4, 512),
            ('prefix-length', b'  header_bytes:usize = const() {"value":40}',
             b'  header_bytes:usize = const() {"value":39}', 0, 512),
            ('prefix-start', b'  first:usize = const() {"value":0}',
             b'  first:usize = const() {"value":1}', 0, 512),
            ('work-offset', b'  work_at:usize = const() {"value":160}',
             b'  work_at:usize = const() {"value":168}', 0, 512),
            ('truncate-status', b'  full_status:u64 = int.cast(status) {"mode":"wrap"}',
             b'  truncated_status:u16 = int.cast(status) {"mode":"wrap"}\n'
             b'  full_status:u64 = int.cast(truncated_status) {"mode":"wrap"}', 1 << 31, 512),
            ('return-zero', b'  ret(status)',
             b'  false_success:u64 = const() {"value":0}\n  ret(false_success)', 1, 512),
            ('preclear-status', b'  jump invoke(begin_runtime,begin_late,begin_pages,begin_size)',
             b'  premature_at:usize = const() {"value":760}\n'
             b'  premature:u64 = const() {"value":0}\n'
             b'  premature_stored:u32 = call(begin_late,premature_at,premature) {"function":"pages_start_write_word"}\n'
             b'  jump invoke(begin_runtime,begin_late,begin_pages,begin_size)', 0, 512),
            ('plan-summary', b'  plan_summary_at:usize = const() {"value":624}',
             b'  plan_summary_at:usize = const() {"value":632}', 4, 512),
            ('fill-summary', b'  fill_summary_at:usize = const() {"value":632}',
             b'  fill_summary_at:usize = const() {"value":624}', 4, 512),
            ('index-summary', b'  index_summary_at:usize = const() {"value":616}',
             b'  index_summary_at:usize = const() {"value":624}', 4, 512),
            ('maximum-file-bound', b'  maximum:u64 = const() {"value":65536}',
             b'  maximum:u64 = const() {"value":65535}', 0, 65536),
        ]
        report['compiled_controls'] = []
        retained_libraries = []
        for name, old, new, status, size in controls:
            assert source.count(old) == 1, name
            directory = output / ('control-' + name)
            directory.mkdir()
            compiled = native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']), directory, name, source.replace(old, new, 1))
            shared = directory / 'control.so'
            linked = link_control(compiled['path'], shared)
            control_library, control, reread_control = load_function(shared)
            configure_double(control_library)
            retained_libraries.append((control_library, reread_control))
            before = initial('control-' + name, file_bytes=size, work=b'\xa5' * 488,
                             count=MASK, previous_status=0xfedcba9876543210)
            observation = execute(name, before, config=(status, 0x800000010000002a),
                                  chosen=control, observer=control_library, expect_difference=True)
            reread_control()
            report['compiled_controls'].append(dict(observation, native=compiled, library=linked,
                                                    source_change=dict(before=old.decode(), after=new.decode())))
        assert report['compiled_control_calls'] == len(controls) == 14
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert replay['cases'] == len(report['cases']) == 178
        assert (replay['original_graph_coordinator_calls'], replay['controlled_graph_coordinator_calls']) == (90, 88)
        assert (replay['original_provider_admitted_calls'], replay['observed_controlled_import_calls']) == (66, 64)
        reread()
        reread_double()
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        assert identity(controlled_path) == report['controlled_library']
        assert sha(double_object.read_bytes()) == double_hash
        for _, check_loaded in retained_libraries:
            check_loaded()
        for row in report['compiled_controls']:
            assert identity(row['library']['path']) == row['library']
            compiled_path = Path(row['native']['path'])
            assert sha(compiled_path.read_bytes()) == row['native']['object_sha256']
            assert sha(compiled_path.with_suffix('.hepta').read_bytes()) == row['native']['source_sha256']
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in tools.values():
            assert identity(row['path']) == row
        report.update(status='PASS', real_coordinator_calls=90, controlled_coordinator_calls=88,
                      actual_coordinator_calls=178, original_provider_admitted_calls=66,
                      observed_controlled_import_calls=64, original_graph_shape_refusals=16,
                      controlled_graph_shape_refusals=16, original_graph_oversize_refusals=8,
                      controlled_graph_oversize_refusals=8, compiled_control_calls=14,
                      complete_root_bytes_compared=sum(SIZES) * 178, guard_bytes_compared=192 * 178,
                      production_guard_bytes_retained=True, independent_trace_readback=replay,
                      trace=identity(output / 'calls.jsonl.gz'), attempts=identity(output / 'attempts.jsonl'),
                      controlled_provider_calls_not_credited_as_originals=True,
                      compiled_controls_not_added_to_production_call_count=True,
                      all_sources_tools_native_inputs_and_loaded_text_reread=True,
                      exact_runtime_stack_proof_and_guest_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None:
            trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_coordinator_calls',
        'original_provider_admitted_calls', 'observed_controlled_import_calls', 'compiled_control_calls',
        'guest_executions')}))


if __name__ == '__main__':
    main()
