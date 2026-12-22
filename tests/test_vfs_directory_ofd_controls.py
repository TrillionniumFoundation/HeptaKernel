#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and detect incorrect FD normalization and OFD cursor publication."""
from __future__ import annotations
import argparse
import ctypes as C
import json
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import vfs_directory_ofd_support as native
import vfs_directory_ofd_reference as reference


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(); output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.vfs-directory-ofd-controls.v1', status='RUNNING',
        positive_call_attempts=0, positive_calls_completed=0, control_call_attempts=0, control_calls_completed=0,
        actual_native_gate_calls=0, new_native_compilations=0, controls=[])
    store = native.batch.BufferStore(output)
    try:
        build = json.loads(args.build_report.read_bytes()); library, production = native.restore(build)
        gate_record = build['originals']['gate']
        gate_library, gate, _ = native.common.load_shared(gate_record['shared']['path'], gate_record['object']['path'], 'f0')
        source = native.SOURCE.read_bytes()
        compiler = Path(build['candidate']['compiler']['path'])
        payload = reference.batch.tombstone_payload(); image = reference.batch.with_payload(payload)
        model = reference.Model(); model.operate(0, 1, 1)
        normal = reference.state(model.encode(), capacity=24)
        highfd = reference.state(model.encode(), fd=0xaabbccdd00000000, capacity=24)
        exhausted = reference.Model(); exhausted.operate(0, 1, 1); exhausted.ofds[0][0] = reference.MASK
        full = reference.state(exhausted.encode(), capacity=24)
        changes = {
            'full-width-fd': (b'v9:u64 = const() {"value":4294967295}', b'v9:u64 = const() {"value":18446744073709551615}', highfd),
            'no-generation-advance': (b'v71:u64 = const() {"value":1}', b'v71:u64 = const() {"value":0}', normal),
            'wrong-cursor-change-polarity': (b'v70:bool = compare.ne(v57,v69)', b'v70:bool = compare.eq(v57,v69)', normal),
            'wrap-exhausted-generation': (b'v54:bool = compare.lt(v52,v53)', b'v54:bool = compare.le(v52,v53)', full),
        }
        original_output = reference.batch.poison(41, 181)
        for name, (old, new, state) in changes.items():
            assert source.count(old) == 1
            altered = source.replace(old, new)
            compiled = native.compile_twice(compiler, altered, output / name / 'object')
            report['new_native_compilations'] += 2
            control_library, control, linked = native.link(gate, compiled, build['originals'], output / name / 'linked', report)
            expected = reference.oracle(image, state, original_output, payload)
            observations = {}
            for label, function in [('positive', production), ('control', control)]:
                observed = native.batch.linear.observe(function, image, state, original_output, expected, report, label, request_readonly=False)
                observations[label] = dict(result=observed['actual_return'], after=store.put(observed['request_after']),
                    output_after=store.put(observed['output_after']), memory=observed['guarded_memory'])
                assert observed['input_unchanged'] and observed['whole_buffer_oracle_matches'] is (label == 'positive'), name
            assert native.sha(Path(compiled['object']['path']).read_bytes()) != build['candidate']['object']['sha256']
            report['controls'].append(dict(name=name, status='DETECTED', compiled=compiled, linked=linked,
                image=store.put(image), payload=store.put(payload), before=store.put(state), output_before=store.put(original_output),
                expected_result=expected[0], expected=store.put(expected[1]), expected_output=store.put(expected[2]), observations=observations))
        report['source_inputs'] = {str(path): native.identity(path) for path in
            (native.SOURCE, Path(__file__).resolve(), Path(native.__file__), Path(reference.__file__), Path(native.author.__file__))}
        for name, row in report['source_inputs'].items():
            path = Path(name); target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
        for row in report['controls']:
            expected = reference.oracle(store.get(row['image']), store.get(row['before']), store.get(row['output_before']), store.get(row['payload']))
            assert expected == (row['expected_result'], store.get(row['expected']), store.get(row['expected_output']))
            for kind, observed in row['observations'].items():
                actual = observed['result'], store.get(observed['after']), store.get(observed['output_after'])
                assert (actual == expected) is (kind == 'positive')
        report['all_complete_buffers_reread'] = True; report['status'] = 'PASS'
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally: native.write_json(output / 'report.json', report)
    print(json.dumps(dict(status=report['status'], controls=len(report['controls']), native_compilations=report['new_native_compilations'],
        positive_calls=report['positive_calls_completed'], control_calls=report['control_calls_completed'], report=str(output / 'report.json')), sort_keys=True))


if __name__ == '__main__': main()
