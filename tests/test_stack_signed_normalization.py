#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Decode signed-normalization fixtures without executing their instructions."""
import argparse
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from test_disk_init_boot_stack import HEAD, TAIL, assembled
import check_disk_init_boot_stack as stack


def run(output):
    output = output.resolve(); output.mkdir(parents=True, exist_ok=False)
    assembler = Path(shutil.which('as') or '').resolve()
    decoder = Path(shutil.which('objdump') or '').resolve()
    tools = {'as': stack.identity(assembler), 'objdump': stack.identity(decoder)}
    inputs = {str(path.relative_to(ROOT)): stack.identity(path)
              for path in {Path(__file__).resolve(), *stack.source_paths()}}
    fixtures = {
        'i8-register': ('movsbq %al,%rax', True),
        'i16-register': ('movswq %ax,%rax', True),
        'i32-register': ('movslq %eax,%rax', True),
        'stack-pointer': ('movslq %eax,%rsp', False),
        'frame-pointer': ('movslq %eax,%rbp', False),
        'saved-stack-pointer': ('movslq %eax,%r12', False),
        'memory-source': ('movslq (%rax),%rax', False),
        'different-source-register': ('movslq %ebx,%rax', False),
    }
    rows = []
    for name, (instruction, admitted) in fixtures.items():
        row = assembled(output, name, HEAD + ' ' + instruction + TAIL, assembler, decoder)
        assert row['status'] == ('PASS' if admitted else 'REJECT'), (name, row)
        if admitted:
            assert row['bound'] == 40 and row['calls'] == 0 and row['functions'] == 1
        else:
            assert row['reason'] == 'unsupported signed scalar normalization'
        rows.append(dict(name=name, instruction=instruction, result=row))
    for name, meta in inputs.items():
        assert stack.identity(ROOT / name) == meta
    assert tools == {'as': stack.identity(assembler), 'objdump': stack.identity(decoder)}
    report = dict(schema='heptakernel.stack-signed-normalization.v1', status='PASS',
        fixtures=rows, admitted=3, refused=5, tools=tools, source_inputs=inputs,
        native_subject_calls=0, guest_executions=0, instruction_bytes_executed=False,
        fixed_stack_bytes=65536, stack_budget_policy_unchanged=True,
        full_linux_acceptance='HOLD')
    (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status='PASS', admitted=3, refused=5, native_subject_calls=0), sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args().output)
