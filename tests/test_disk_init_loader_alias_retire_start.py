#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh ordinary-provider semantic checks; no production privileged host load."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Host qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_loader_alias_retire_start_build_support as native
import author_disk_init_loader_alias_retire_start as author
import loader_alias_retire_start_oracle as oracle

SCHEMA = 'heptakernel.disk-init-loader-alias-retire-start-host.v1'
C_SOURCE = ROOT / 'tests/fixtures/disk_init_loader_alias_retire_start_host.c'
sha, identity, write_json, elf = native.sha, native.identity, native.write_json, native.elf
CONTROLS = ('late-increment', 'clear-old-status', 'low32-count',
            'low32-publication', 'low32-return', 'swapped-provider-arguments')
OBSERVED = '''fn las_provider(request:u64,tables:u64,receipt:u64) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(request:u64,tables:u64,receipt:u64)
  log:u64 = const() {"value":3145728}
  zero:u64 = const() {"value":0}
  eight:u64 = const() {"value":8}
  sixteen:u64 = const() {"value":16}
  state:u64 = call(log,eight) {"function":"las_retire_load64"}
  old_entries:u64 = call(log,sixteen) {"function":"las_retire_load64"}
  one:u64 = const() {"value":1}
  entries:u64 = int.add.wrap(old_entries,one)
  _ = call(log,sixteen,entries) {"function":"las_retire_store64"}
  count:u64 = call(state,zero) {"function":"las_retire_load64"}
  previous:u64 = call(state,eight) {"function":"las_retire_load64"}
  o24:u64 = const() {"value":24}
  o32:u64 = const() {"value":32}
  o40:u64 = const() {"value":40}
  o48:u64 = const() {"value":48}
  o56:u64 = const() {"value":56}
  _ = call(log,o24,request) {"function":"las_retire_store64"}
  _ = call(log,o32,tables) {"function":"las_retire_store64"}
  _ = call(log,o40,receipt) {"function":"las_retire_store64"}
  _ = call(log,o48,count) {"function":"las_retire_store64"}
  _ = call(log,o56,previous) {"function":"las_retire_store64"}
  result:u64 = call(log,zero) {"function":"las_retire_load64"}
  ret(result)
end
'''
PURE = '''fn las_provider(request:u64,tables:u64,receipt:u64) -> (u64) effects(trap) entry(start)
block start(request:u64,tables:u64,receipt:u64)
  s17:u64 = const() {"value":17}
  s47:u64 = const() {"value":47}
  s41:u64 = const() {"value":41}
  s23:u64 = const() {"value":23}
  tl:u64 = int.shl.checked(tables,s17)
  tr:u64 = int.shr.checked(tables,s47)
  rotated_tables:u64 = bit.or(tl,tr)
  ol:u64 = int.shl.checked(receipt,s41)
  oright:u64 = int.shr.checked(receipt,s23)
  rotated_receipt:u64 = bit.or(ol,oright)
  sum:u64 = int.add.wrap(request,rotated_tables)
  result:u64 = bit.xor(sum,rotated_receipt)
  ret(result)
end
'''


def replace_once(text, before, after):
    assert text.count(before) == 1
    return text.replace(before, after)


def ordinary_source(mode, mutation=None):
    coordinator = author.COORDINATOR
    inc = '  _ = call(is,zero,next_count) {"function":"las_retire_store64"}\n'
    call = '  status:u64 = call(ir,it,io) {"function":"las_provider"}\n'
    publish = '  _ = call(is,eight,status) {"function":"las_retire_store64"}\n'
    if mutation == 'late-increment':
        coordinator = replace_once(coordinator, inc, '')
        coordinator = replace_once(coordinator, call, call + inc)
    elif mutation == 'clear-old-status':
        coordinator = replace_once(coordinator, call,
            '  early_offset:u64 = const() {"value":8}\n'
            '  _ = call(is,early_offset,zero) {"function":"las_retire_store64"}\n' + call)
    elif mutation == 'low32-count':
        coordinator = replace_once(coordinator, inc,
            '  small_count:u32 = int.cast(next_count) {"mode":"wrap"}\n'
            '  narrow_count:u64 = int.cast(small_count) {"mode":"wrap"}\n'
            '  _ = call(is,zero,narrow_count) {"function":"las_retire_store64"}\n')
    elif mutation == 'low32-publication':
        coordinator = replace_once(coordinator, publish,
            '  small_status:u32 = int.cast(status) {"mode":"wrap"}\n'
            '  narrow_status:u64 = int.cast(small_status) {"mode":"wrap"}\n'
            '  _ = call(is,eight,narrow_status) {"function":"las_retire_store64"}\n')
    elif mutation == 'low32-return':
        coordinator = replace_once(coordinator, '  ret(status)\nblock refused()',
            '  small_return:u32 = int.cast(status) {"mode":"wrap"}\n'
            '  narrow_return:u64 = int.cast(small_return) {"mode":"wrap"}\n'
            '  ret(narrow_return)\nblock refused()')
    elif mutation == 'swapped-provider-arguments':
        coordinator = replace_once(coordinator, call,
            '  status:u64 = call(it,ir,io) {"function":"las_provider"}\n')
    else:
        assert mutation is None
    private = author.retained_source()[1]
    helpers = ''.join(author.function_body(private, name)
        for name in ('las_retire_load64', 'las_retire_store64'))
    assert mode in ('observed', 'pure')
    source = author.HEADER + coordinator + (OBSERVED if mode == 'observed' else PURE) + helpers
    assert not any(op in source for op in ('x86.cr', 'x86.msr', 'x86.rflags'))
    return source.encode()


def source_paths():
    return native.local_python_closure({*native.source_paths(), Path(__file__).resolve(),
        Path(oracle.__file__).resolve(), C_SOURCE})


def compile_command(output, name, argv):
    completed = subprocess.run(argv, capture_output=True, timeout=60)
    (output / (name + '.stdout')).write_bytes(completed.stdout)
    (output / (name + '.stderr')).write_bytes(completed.stderr)
    assert completed.returncode == 0, (argv, completed.stderr.decode(errors='replace'))
    return dict(command=argv, stdout=identity(output / (name + '.stdout')),
                stderr=identity(output / (name + '.stderr')))


def ordinary_text(data):
    parsed = elf(data)
    text = parsed['sections']['.text']['data']
    assert all(not row['size'] for row in parsed['sections'].values()
               if row['type'] in (4, 9))
    return text


def check_no_privileged_instructions(path):
    result = subprocess.run(['objdump', '-d', str(path)], capture_output=True,
                            check=True, timeout=30)
    text = result.stdout.decode()
    assert not re.search(r'%cr[0-9]|%dr[0-9]|\t(?:cli|sti|hlt|iret\w*|sysret\w*|syscall|'
                         r'rdmsr|wrmsr|lgdt|lidt|ltr|lmsw|invlpg|swapgs)\b', text)
    return sha(result.stdout)


def build_variant(output, compiler, mode, mutation=None):
    source = ordinary_source(mode, mutation)
    row = native.common.compile_source(output, 'ordinary', compiler, source, native.EXPORT)
    object_data = Path(row['path']).read_bytes()
    parsed = native.common.object_shape(object_data, native.EXPORT)
    library = output / 'ordinary.so'
    link = compile_command(output, 'link', ['ld', '-shared', '-z', 'noexecstack',
                           '-o', str(library), row['path']])
    text = parsed['sections']['.text']['data']
    assert ordinary_text(library.read_bytes()) == text
    (output / 'loaded-text.bin').write_bytes(text)
    return dict(mode=mode, mutation=mutation, compiled=row, library=identity(library),
                link=link, loaded_text=identity(output / 'loaded-text.bin'),
                export_offset=parsed['symbols'][native.EXPORT]['value'],
                ordinary_disassembly_sha256=check_no_privileged_instructions(library),
                production_privileged_provider_present=False)


def protocol_input(cases):
    parts = [struct.pack('<2Q', oracle.MAGIC, len(cases))]
    for case in cases:
        parts += [struct.pack('<4Q', *case['args']), oracle.before(case)]
    return b''.join(parts)


def analyze_observations(cases, input_data, output_data, *, expect_control):
    assert input_data == protocol_input(cases)
    header = struct.pack('<2Q', oracle.MAGIC, len(cases))
    stride = 2 * oracle.ALLOCATION_BYTES + 8
    assert output_data[:16] == header
    assert len(output_data) == 16 + len(cases) * stride
    outcomes = []
    for index, case in enumerate(cases):
        at = 16 + index * stride
        before = output_data[at:at + oracle.ALLOCATION_BYTES]
        result = struct.unpack_from('<Q', output_data, at + oracle.ALLOCATION_BYTES)[0]
        after = output_data[at + oracle.ALLOCATION_BYTES + 8:at + stride]
        assert before == oracle.before(case), ('actual before allocation mismatch', case['name'])
        expected_result, expected_after = oracle.expected(case, before)
        differences = [i for i, (a, b) in enumerate(zip(after, expected_after)) if a != b]
        detected = result != expected_result or bool(differences)
        assert detected == expect_control, (case['name'], result, expected_result, differences[:16])
        outcomes.append(dict(name=case['name'], return_value=result,
            expected_return_value=expected_result, admitted_state=oracle.admitted(case['args']),
            before_sha256=sha(before), after_sha256=sha(after),
            expected_after_sha256=sha(expected_after), detected_control=detected,
            differing_allocation_bytes=len(differences), first_differing_offsets=differences[:16]))
    return outcomes


def execute_variant(output, variant, cases, observer, *, control):
    input_data = protocol_input(cases)
    (output / 'observer-input.bin').write_bytes(input_data)
    command = [str(observer), variant['library']['path'], native.EXPORT,
               variant['loaded_text']['path'], str(variant['export_offset'])]
    before_library = identity(variant['library']['path'])
    result = subprocess.run(command, input=input_data, capture_output=True, timeout=60)
    (output / 'observer-output.bin').write_bytes(result.stdout)
    (output / 'observer.stderr').write_bytes(result.stderr)
    assert result.returncode == 0 and not result.stderr, (
        result.returncode, result.stderr.decode(errors='replace'))
    assert identity(variant['library']['path']) == before_library
    outcomes = analyze_observations(cases, input_data, result.stdout, expect_control=control)
    write_json(output / 'cases.json', cases)
    write_json(output / 'outcomes.json', outcomes)
    return dict(command=command, cases=identity(output / 'cases.json'),
        outcomes=identity(output / 'outcomes.json'), input=identity(output / 'observer-input.bin'),
        output=identity(output / 'observer-output.bin'), stderr=identity(output / 'observer.stderr'),
        completed_entries=len(cases), compiled_control=control,
        all_loaded_text_checked_before_and_after_each_entry=True,
        complete_allocation_bytes_compared=2 * len(cases) * oracle.ALLOCATION_BYTES)


def verify_variant(output, row, cases, observer, *, control):
    variant, observation = row['variant'], row['observation']
    source = ordinary_source(variant['mode'], variant['mutation'])
    compiled = variant['compiled']
    assert (output / 'source.hepta').read_bytes() == source
    native.common.verify_compile(compiled, output, 'ordinary', output / 'source.hepta',
                                 native.EXPORT)
    parsed = native.common.object_shape(Path(compiled['path']).read_bytes(), native.EXPORT)
    assert variant['library'] == identity(output / 'ordinary.so')
    assert variant['loaded_text'] == identity(output / 'loaded-text.bin')
    text = parsed['sections']['.text']['data']
    assert ordinary_text((output / 'ordinary.so').read_bytes()) == text
    assert (output / 'loaded-text.bin').read_bytes() == text
    assert variant['export_offset'] == parsed['symbols'][native.EXPORT]['value']
    assert variant['ordinary_disassembly_sha256'] == check_no_privileged_instructions(output / 'ordinary.so')
    assert variant['production_privileged_provider_present'] is False
    assert variant['link']['command'] == ['ld', '-shared', '-z', 'noexecstack',
        '-o', str(output / 'ordinary.so'), compiled['path']]
    assert variant['link']['stdout'] == identity(output / 'link.stdout')
    assert variant['link']['stderr'] == identity(output / 'link.stderr')
    assert not (output / 'link.stdout').read_bytes() and not (output / 'link.stderr').read_bytes()
    assert json.loads((output / 'cases.json').read_bytes()) == cases
    actual = analyze_observations(cases, (output / 'observer-input.bin').read_bytes(),
        (output / 'observer-output.bin').read_bytes(), expect_control=control)
    assert json.loads((output / 'outcomes.json').read_bytes()) == actual
    assert observation['command'] == [str(observer), str(output / 'ordinary.so'),
        native.EXPORT, str(output / 'loaded-text.bin'), str(variant['export_offset'])]
    for key, file in [('cases','cases.json'),('outcomes','outcomes.json'),
                      ('input','observer-input.bin'),('output','observer-output.bin'),
                      ('stderr','observer.stderr')]:
        assert observation[key] == identity(output / file)
    assert not (output / 'observer.stderr').read_bytes()
    assert observation['completed_entries'] == len(cases)
    assert observation['compiled_control'] == control
    assert observation['all_loaded_text_checked_before_and_after_each_entry'] is True
    assert observation['complete_allocation_bytes_compared'] == 2 * len(cases) * oracle.ALLOCATION_BYTES
    return len(cases)


def verify_saved(report_path):
    report = json.loads(Path(report_path).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    output = Path(report['output']).resolve()
    assert str(output) == report['output']
    native.verify(report['component_report']['path'])
    assert report['component_report'] == identity(report['component_report']['path'])
    native.verify_sources(output, report['source_inputs'], source_paths())
    assert report['tools'] == {name: identity(shutil.which(name)) for name in
                               (*native.TOOLS, 'cc')}
    observer = output / 'ordinary-observer'
    assert report['observer']['executable'] == identity(observer)
    assert report['observer']['source'] == identity(C_SOURCE)
    assert report['observer']['pie'] is True and observer.read_bytes()[16:18] == b'\x03\x00'
    assert report['observer']['command'] == ['cc', '-std=c11', '-O2', '-fPIE', '-pie',
        '-Wall', '-Wextra', '-Werror', '-o', str(observer), str(C_SOURCE), '-ldl']
    for key in ('stdout','stderr'):
        assert report['observer'][key] == identity(output / ('observer-build.' + key))
        assert not (output / ('observer-build.' + key)).read_bytes()
    cases = oracle.cases()
    subjects = controls = 0
    assert set(report['subjects']) == {'observed','pure'}
    for mode in ('observed','pure'):
        rows = [case for case in cases if case['mode'] == mode]
        row = report['subjects'][mode]
        assert row['variant']['mode'] == mode and row['variant']['mutation'] is None
        subjects += verify_variant(output / mode, row, rows, observer, control=False)
    assert set(report['controls']) == set(CONTROLS)
    for mutation in CONTROLS:
        mode = 'pure' if mutation == 'swapped-provider-arguments' else 'observed'
        row = report['controls'][mutation]
        assert (row['variant']['mode'],row['variant']['mutation']) == (mode,mutation)
        controls += verify_variant(output / mutation, row, [oracle.control_case(mode)],
                                   observer, control=True)
    assert report['native_subject_entries'] == subjects == 134
    assert report['compiled_control_entries'] == controls == 6
    assert report['production_privileged_host_entries'] == report['guest_executions'] == 0
    assert report['default_runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD'
    assert report['lost_previous_batch_reused'] is False
    artifacts = {str(path.relative_to(output)):identity(path) for path in output.rglob('*')
                 if path.is_file() and path not in (output / 'report.json', output / 'saved-replay.json')}
    assert report['artifacts'] == artifacts
    assert not any(path.is_symlink() for path in output.rglob('*'))
    return dict(status='PASS_SAVED_READBACK', verified_subject_entries=subjects,
                verified_control_entries=controls, native_entries_added=0,
                guest_executions_added=0)


def run(component_report, output):
    component_report = Path(component_report).resolve()
    component = native.verify(component_report)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='RUNNING', output=str(output),
        component_report=identity(component_report), native_subject_entries=0,
        compiled_control_entries=0, production_privileged_host_entries=0,
        guest_executions=0, default_runtime_qualified=False,
        full_linux_acceptance='HOLD', lost_previous_batch_reused=False,
        subjects={}, controls={})
    try:
        report['source_inputs'] = native.snapshot_sources(output, source_paths())
        report['tools'] = {name:identity(shutil.which(name)) for name in (*native.TOOLS,'cc')}
        observer = output / 'ordinary-observer'
        build = compile_command(output, 'observer-build', ['cc','-std=c11','-O2',
            '-fPIE','-pie','-Wall','-Wextra','-Werror','-o',str(observer),str(C_SOURCE),'-ldl'])
        assert observer.read_bytes()[16:18] == b'\x03\x00'
        report['observer'] = dict(**build, executable=identity(observer),
                                  source=identity(C_SOURCE), pie=True)
        cases = oracle.cases()
        compiler = Path(component['compiler']['path'])
        for mode in ('observed','pure'):
            directory = output / mode
            variant = build_variant(directory, compiler, mode)
            rows = [case for case in cases if case['mode'] == mode]
            observation = execute_variant(directory, variant, rows, observer, control=False)
            report['subjects'][mode] = dict(variant=variant, observation=observation)
            report['native_subject_entries'] += observation['completed_entries']
        for mutation in CONTROLS:
            mode = 'pure' if mutation == 'swapped-provider-arguments' else 'observed'
            directory = output / mutation
            variant = build_variant(directory, compiler, mode, mutation)
            observation = execute_variant(directory, variant, [oracle.control_case(mode)],
                                          observer, control=True)
            report['controls'][mutation] = dict(variant=variant, observation=observation)
            report['compiled_control_entries'] += observation['completed_entries']
        report['status'] = 'PASS'
        report['artifacts'] = {str(path.relative_to(output)):identity(path)
            for path in output.rglob('*') if path.is_file()}
        write_json(output / 'report.json', report)
        replay = verify_saved(output / 'report.json')
        write_json(output / 'saved-replay.json', replay)
    except BaseException as exc:
        report.update(status='FAIL', error=repr(exc))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--component-report', type=Path)
    p.add_argument('--output', type=Path)
    p.add_argument('--verify-only', type=Path)
    args = p.parse_args()
    if args.verify_only:
        result = verify_saved(args.verify_only)
    else:
        if not args.component_report or not args.output:
            p.error('need --component-report and --output')
        report = run(args.component_report, args.output)
        result = {key:report[key] for key in ('status','native_subject_entries',
            'compiled_control_entries','production_privileged_host_entries','guest_executions')}
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
