#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-text controls for the runtime object's unchanged instruction policy."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Disassembly policy controls require Python assertions')

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / 'tools/build_disk_init_runtime.py'
PATTERNS = (
    r'\b(?:swapgs|iretq?|iretl|sysretq?|syscall|lidt|ltr)\b',
    r'\bint\s+\$0x80|\bout\s+[^\n]*\$0xf4',
    r'\bout\w*\s+[^\n]*\$0x(?:21|a1|e9)\b',
)
OBSERVED = Path('/__w/HeptaKernel/HeptaKernel/build/syscall-exit-stack-runtime/'
                'revisions/20261214T061836Z-61c9ed8f05c6/build/runtime.o')
BODY = (
    '\nDisassembly of section .text.boot:\n\n'
    '0000000000000000 <_start>:\n'
    '       0:\tfa                   \tcli\n'
    '       1:\tfc                   \tcld\n'
    '       2:\te8 00 00 00 00       \tcall   7 <_start+0x7>\n'
    '       3: R_X86_64_PLT32 native_syscall_capture-0x4\n'
    '0000000000000007 <syscall_callback>:\n'
    '       7:\tc3                   \tret\n'
)


def complete(observer, body=BODY):
    return '\n' + str(observer) + ':     file format elf64-x86-64\n' + body


def qualify(source):
    """Execute only the policy function, never import/build/run a native image."""
    tree = ast.parse(source)
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    checker = functions['check_assembly_disassembly']
    calls = [node for node in ast.walk(checker) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute)
             and isinstance(node.func.value, ast.Name)
             and node.func.value.id == 're' and node.func.attr == 'search']
    assert [ast.literal_eval(node.args[0]) for node in calls] == list(PATTERNS)
    assert all(isinstance(node.args[1], ast.Name) and node.args[1].id == 'dis' for node in calls)
    build = functions['build']
    policy_calls = [node for node in ast.walk(build) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == 'check_assembly_disassembly']
    assert len(policy_calls) == 1
    assert ast.dump(policy_calls[0], include_attributes=False) == ast.dump(
        ast.parse('check_assembly_disassembly(dis,observer)', mode='eval').body,
        include_attributes=False)
    # Raw dis remains the original command result and feeds the existing
    # relocation inventory and legacy-adapter checks after the policy call.
    assignments = [node for node in ast.walk(build) if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'dis'
                           for target in node.targets)]
    assert len(assignments) == 1 and assignments[0].lineno < policy_calls[0].lineno
    assert ast.dump(assignments[0].value, include_attributes=False) == ast.dump(ast.parse(
        "command(output,'disassembly',['objdump','-dr',observer],commands).decode()",
        mode='eval').body, include_attributes=False)
    relocation_checks = [node for node in ast.walk(build) if isinstance(node, ast.Call)
                         and isinstance(node.func, ast.Attribute)
                         and isinstance(node.func.value, ast.Name)
                         and node.func.value.id == 're' and node.func.attr == 'findall'
                         and len(node.args) == 2 and isinstance(node.args[1], ast.Name)
                         and node.args[1].id == 'dis']
    assert len(relocation_checks) == 1 and relocation_checks[0].lineno > policy_calls[0].lineno
    assert "r'\\bR_X86_64_PLT32\\s+'+re.escape(target)+r'-',dis" in source
    assert "assert 'native_vfs_syscall_frame' not in dis and 'adapt_frame' not in BOOT.read_text()" in source
    scope = {'re': re}
    exec(compile(ast.Module(body=[checker], type_ignores=[]), str(BUILDER), 'exec'), scope)
    check = scope['check_assembly_disassembly']
    cases = []

    def case(label, text, observer, accepted):
        before = text
        try:
            check(text, observer)
        except AssertionError:
            result = False
        else:
            result = True
        assert result is accepted, (label, result, accepted)
        assert text == before
        cases.append(dict(label=label, accepted=result, bytes=len(text.encode()),
                          sha256=hashlib.sha256(text.encode()).hexdigest()))

    for label, observer in (
        ('ordinary-object-path', Path('/tmp/runtime.o')),
        ('actual-failed-build-path', OBSERVED),
        ('forbidden-words-only-in-header', Path('/tmp/syscall/iretq/swapgs/lidt/ltr/runtime.o')),
    ):
        case(label, complete(observer), observer, True)
    case('body-without-final-newline', complete(OBSERVED, BODY.rstrip('\n')), OBSERVED, True)
    good = complete(OBSERVED)
    header = str(OBSERVED) + ':     file format elf64-x86-64\n'
    malformed = (
        ('missing-header', '\n' + BODY),
        ('duplicate-exact-header', good + header),
        ('different-object-path', good.replace(str(OBSERVED), '/tmp/other-runtime.o', 1)),
        ('wrong-object-format', good.replace('elf64-x86-64', 'elf32-i386', 1)),
        ('short-header-spacing', good.replace(':     file format', ':    file format', 1)),
        ('extra-header-spacing', good.replace(':     file format', ':      file format', 1)),
        ('indented-header', good.replace(header, ' ' + header, 1)),
        ('trailing-header-space', good.replace(header, header[:-1] + ' \n', 1)),
        ('header-carriage-return', good.replace(header, header[:-1] + '\r\n', 1)),
        ('second-different-header', good + '/tmp/other.o:     file format elf64-x86-64\n'),
        ('second-wrong-format', good + str(OBSERVED) + ':     file format elf32-i386\n'),
        ('missing-header-newline', header.rstrip('\n')),
    )
    for label, text in malformed:
        case(label, text, OBSERVED, False)
    forbidden = (
        ('swapgs', '0f 01 f8', 'swapgs'),
        ('iret', 'cf', 'iret'),
        ('iretq', '48 cf', 'iretq'),
        ('iretl', 'cf', 'iretl'),
        ('sysret', '0f 07', 'sysret'),
        ('sysretq', '48 0f 07', 'sysretq'),
        ('syscall', '0f 05', 'syscall'),
        ('lidt', '0f 01 18', 'lidt   (%rax)'),
        ('ltr', '0f 00 d8', 'ltr    %ax'),
        ('int80', 'cd 80', 'int    $0x80'),
        ('debug-exit-port', 'e6 f4', 'out    %al,$0xf4'),
    )
    for label, encoded, instruction in forbidden:
        line = '      20:\t' + encoded + '\t' + instruction + '\n'
        case('instruction-' + label, good + line, OBSERVED, False)
    for mnemonic, encoded, register in (
        ('out', 'e6', '%al'), ('outb', 'e6', '%al'),
        ('outw', '66 e7', '%ax'), ('outl', 'e7', '%eax'),
    ):
        for port in ('21', 'a1', 'e9'):
            line = '      20:\t' + encoded + ' ' + port + '\t' + mnemonic + '    ' + register + ',$0x' + port + '\n'
            case('instruction-' + mnemonic + '-' + port, good + line, OBSERVED, False)
    for label, line in (
        ('symbol-label', '0000000000000020 <syscall>:\n'),
        ('relocation-line', '      21: R_X86_64_PLT32 syscall-0x4\n'),
        ('noninstruction-line', 'unparsed metadata: swapgs\n'),
        ('comment-line', '      20:\t90\tnop # syscall\n'),
        ('extra-path-line', '/tmp/syscall/runtime.o\n'),
    ):
        case('retained-' + label, good + line, OBSERVED, False)
    return dict(schema='heptakernel.disk-init-runtime-disassembly-text.v1', status='PASS',
                source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                unchanged_forbidden_patterns=list(PATTERNS),
                accepted=sum(row['accepted'] for row in cases),
                rejected=sum(not row['accepted'] for row in cases), cases=cases,
                raw_disassembly_command_and_relocation_scan_preserved=True,
                actual_native_calls=0, actual_image_executions=0, guest_executions=0,
                protected_memory_probes=0, modified_machine_code_executions=0,
                stack_qualified=False, runtime_qualified=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builder', type=Path, default=BUILDER)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    raw = args.builder.read_bytes()
    report = qualify(raw.decode())
    assert args.builder.read_bytes() == raw
    report['builder'] = str(args.builder.resolve())
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: report[key] for key in
        ('schema','status','accepted','rejected','actual_native_calls','actual_image_executions',
         'guest_executions','runtime_qualified')}, sort_keys=True))


if __name__ == '__main__':
    main()
