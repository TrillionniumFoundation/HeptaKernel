#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Decode signed-normalization fixtures without executing their instructions."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import check_hia_kernel_buffer_stack as stack


BASE = 0x100000
HEAD = '.text\nentry:\n push %rbp\n mov %rsp,%rbp\n sub $32,%rsp\n'
TAIL = '\n leave\n ret\n'


def assembled(output, name, source, assembler, objdump):
    """Decode only, using the isolated observer without importing old controls."""
    directory = output / name
    directory.mkdir()
    path, obj = directory / 'fixture.S', directory / 'fixture.o'
    path.write_text(source)
    argv = [str(assembler), '--64', '-o', str(obj), str(path)]
    run = subprocess.run(argv, capture_output=True, check=True, timeout=30)
    assert not run.stderr
    (directory / 'command.json').write_text(json.dumps(argv, indent=2, sort_keys=True) + '\n')
    parsed = stack.elf(obj.read_bytes())
    raw = parsed['sections']['.text']['data']
    instructions = stack.decode(raw, BASE, objdump)
    analyzer = stack.Analyzer(instructions, [(BASE, BASE + len(raw))], {}, -1, 65536)
    try:
        result = analyzer.function(BASE, 'native')
    except stack.ProofError as error:
        result = dict(status='REJECT', reason=str(error))
    else:
        result = dict(status='PASS', bound=result['bytes'],
                      functions=len(analyzer.functions),
                      calls=sum(len(row['calls']) for row in analyzer.functions.values()))
    result.update(source=stack.identity(path), object=stack.identity(obj))
    (directory / 'result.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result


def run(output):
    output = output.resolve(); output.mkdir(parents=True, exist_ok=False)
    assert Path(stack.__file__).resolve() == ROOT / 'tools/check_hia_kernel_buffer_stack.py'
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
