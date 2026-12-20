#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the exact unsigned Core encodings without executing fixture code."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Arithmetic stack controls require assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import check_stack_unsigned_core_arithmetic as stack

BASE = 0x100000
HEAD = bytes.fromhex('55 48 89 e5 48 83 ec 20')
TAIL = bytes.fromhex('c9 c3')


def run(output: Path):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    decoder = Path(shutil.which('objdump') or '').resolve()
    assert decoder.is_file()
    identities = {str(path): stack.identity(path) for path in (
        Path(__file__).resolve(), Path(stack.__file__).resolve(), stack.POLICY, decoder)}
    policy = stack.load_policy()
    assert policy['minimum_capacity_multiple'] == 3
    assert policy['additional_reserve_bytes'] == 4096
    cases = []

    def control(name, body, *, accepted, divide_sites=0, native=True):
        # The decoder, not synthetic mnemonic metadata, supplies every opcode,
        # operand, instruction length and instruction boundary to the analyzer.
        raw = (HEAD + body + TAIL) if native else (body + bytes.fromhex('fa f4 eb fc'))
        path = output / (name + '.bin')
        path.write_bytes(raw)
        decoded = stack.decode(raw, BASE, decoder)
        symbols = {} if native else {
            'boot_flow_end': BASE + len(body),
            'fatal_status': BASE + len(body),
            'halt_forever': BASE + len(body),
        }
        analyzer = stack.Analyzer(decoded, [(BASE, BASE + len(raw))], symbols, -1, 65536)
        error = None
        bound = None
        try:
            bound = analyzer.function(BASE, 'native' if native else 'boot')
        except stack.ProofError as caught:
            error = str(caught)
        assert (error is None) is accepted, (name, error, bound)
        if accepted:
            assert bound['bytes'] == 40 and bound['return_sites'] == 1
            assert not bound['calls'] and not analyzer.handoff_sites and not analyzer.trap_sites
            assert len(analyzer.arithmetic_trap_sites) == divide_sites
            for address in analyzer.arithmetic_trap_sites:
                assert decoded[address].raw == bytes.fromhex('48 f7 f1')
        else:
            assert error and any(reason in error for reason in (
                'unsupported arithmetic encoding or operand',
                'unsupported instruction', 'stack extent exhausted'))
        cases.append(dict(name=name, expected='ACCEPT' if accepted else 'REJECT',
            result='ACCEPT' if error is None else 'REJECT', reason=error,
            fixture=stack.identity(path), graph=bound,
            possible_divide_exception_sites=sorted(analyzer.arithmetic_trap_sites)))

    control('ordinary-frame-baseline', b'', accepted=True)
    control('exact-div-rcx', bytes.fromhex('48 f7 f1'), accepted=True, divide_sites=1)
    control('exact-not-rax', bytes.fromhex('48 f7 d0'), accepted=True)
    control('both-core-encodings', bytes.fromhex('48 f7 d0 48 f7 f1'),
            accepted=True, divide_sites=1)
    control('two-distinct-division-sites', bytes.fromhex('48 f7 f1 48 f7 f1'),
            accepted=True, divide_sites=2)

    # Other registers, operand widths, memory operands and signed division are
    # outside this small instruction model. In particular NOT must never gain a
    # route to silently change RSP, RBP or the fail-stop saved R12 register.
    for name, encoding in (
        ('div-rax', '48 f7 f0'), ('div-rdx', '48 f7 f2'),
        ('div-rsp', '48 f7 f4'), ('div-rbp', '48 f7 f5'),
        ('div-r12', '49 f7 f4'), ('div-ecx', 'f7 f1'),
        ('div-cx', '66 f7 f1'), ('div-cl', 'f6 f1'),
        ('div-memory', '48 f7 31'), ('signed-idiv-rcx', '48 f7 f9'),
        ('not-rcx', '48 f7 d1'), ('not-rsp', '48 f7 d4'),
        ('not-rbp', '48 f7 d5'), ('not-r12', '49 f7 d4'),
        ('not-eax', 'f7 d0'), ('not-ax', '66 f7 d0'),
        ('not-al', 'f6 d0'), ('not-memory', '48 f7 10'),
        ('neg-rax', '48 f7 d8'),
    ):
        control(name, bytes.fromhex(encoding), accepted=False)
    control('div-rejected-in-assembly-boot', bytes.fromhex('48 f7 f1'),
            accepted=False, native=False)
    control('not-rejected-in-assembly-boot', bytes.fromhex('48 f7 d0'),
            accepted=False, native=False)
    control('division-does-not-hide-frame-exhaustion',
            bytes.fromhex('48 f7 f1 48 81 ec 00 00 01 00'), accepted=False)
    assert len(cases) == 27
    assert all(stack.identity(path) == before for path, before in identities.items())
    result = dict(schema='heptakernel.unsigned-core-arithmetic-stack-controls.v1',
        status='PASS', cases=cases, accepted_controls=5, rejected_controls=22,
        source_and_tool_identities=identities, original_stack_policy_preserved=True,
        possible_divide_exceptions_recorded=True, divide_exception_freedom_proved=False,
        fixture_machine_code_executions=0, native_component_entries=0,
        guest_executions=0, runtime_qualified=False)
    (output / 'report.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    result = run(parser.parse_args().output)
    print(json.dumps({key: result[key] for key in (
        'status', 'accepted_controls', 'rejected_controls',
        'fixture_machine_code_executions', 'runtime_qualified')}))


if __name__ == '__main__':
    main()
