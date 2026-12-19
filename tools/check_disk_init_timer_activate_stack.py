#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind and analyze the timer coordinator with the unchanged privileged terminal."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer coordinator stack analysis requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_boot_stack as stack
import disk_init_timer_activate_build_support as native


def check(report_path, output):
    report_path = Path(report_path).resolve()
    output = Path(output).resolve()
    original_report = report_path.read_bytes()
    built = json.loads(original_report)
    assert report_path == Path(built['output']).resolve() / 'report.json'
    assert not output.is_relative_to(Path(built['output']).resolve())
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema='heptakernel.disk-init-timer-activate-stack.v1',
        status='CHECKING', output=str(output), scope='standalone component',
        runtime_qualified=False, actual_caller_debt_included=False,
        full_runtime_stack_proved=False, actual_privileged_terminal_calls=0,
        native_libraries_loaded=0, subject_calls=0, guest_executions=0,
        full_linux_acceptance='HOLD')
    try:
        native.verify(built)
        paths = {*native.source_paths(), *stack.source_paths(), Path(__file__).resolve()}
        inputs = {str(path.relative_to(ROOT)): native.identity(path) for path in sorted(paths)}
        for name, row in inputs.items():
            copied = output / 'inputs' / name
            copied.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert native.sha(raw) == row['sha256']
            copied.write_bytes(raw)
        objdump = shutil.which('objdump')
        assert objdump
        decoder = native.identity(Path(objdump).resolve())
        image = built['static_link']['image']
        raw = Path(image['path']).read_bytes()
        assert native.identity(image['path']) == image
        bound = native.linked_bindings(built['caller'], built['terminals'], image['path'])
        assert bound == built['static_link']['binding']
        parsed = native.elf(raw)
        text = parsed['sections']['.text']
        spans = [(bound['caller']['base'], bound['caller']['base'] + bound['caller']['bytes'])]
        for row in bound['terminals'].values():
            spans.append((row['linked_text_base'], row['linked_text_base'] + row['text_bytes']))
        assert len(spans) == 2 and sorted(spans)[0][1] <= sorted(spans)[1][0]
        symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
        instructions = stack.decode(text['data'], text['address'], decoder['path'])
        policy = stack.load_policy()
        analyzer = stack.Analyzer(instructions, spans, symbols, -1, 65536)
        measured = analyzer.function(symbols[native.EXPORT])
        assert measured['return_sites'] > 0 and not analyzer.handoff_sites
        inclusive = measured['bytes'] + 8
        required = inclusive * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
        assert required <= 65536
        result.update(status='PASS', native_report=native.identity(report_path),
            image=image, image_binding=bound, source_inputs=inputs, objdump=decoder,
            stack_policy=native.identity(stack.POLICY), function_stack_bytes=measured['bytes'],
            external_call_return_bytes=8, with_one_call_return_bytes=inclusive,
            minimum_capacity_multiple=3, additional_reserve_bytes=4096,
            required_stack_bytes=required, fixed_stack_bytes=65536,
            remaining_after_policy_bytes=65536-required,
            functions=[row for _, row in sorted(analyzer.functions.items())],
            reachable_instructions=len(analyzer.decoded_reachable),
            synchronous_trap_sites=sorted(analyzer.trap_sites),
            all_reachable_direct_calls_analyzed=True,
            future_caller_composition='caller_debt + 8 + function_stack_bytes')
        native.verify(built)
        assert report_path.read_bytes() == original_report
        assert Path(image['path']).read_bytes() == raw and native.identity(decoder['path']) == decoder
        for name, row in inputs.items():
            assert native.identity(ROOT / name) == row
            assert native.sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        result['all_sources_tools_objects_and_stack_inputs_reread'] = True
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        native.write_json(output / 'report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = check(args.native_report, args.output)
    print(json.dumps({key: result[key] for key in ('status', 'function_stack_bytes',
        'required_stack_bytes', 'fixed_stack_bytes', 'runtime_qualified', 'subject_calls',
        'actual_privileged_terminal_calls', 'guest_executions')}, sort_keys=True))


if __name__ == '__main__':
    main()
