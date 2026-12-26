#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile bounded native SIDT admission around the unchanged v3 detachment."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_x86_owner_terminal_teardown_v3 as prior

require, identity, read, sha = prior.require, prior.identity, prior.read, prior.sha
owner, release = prior.prior.owner, prior.prior
SCHEMA = 'heptakernel.owner-terminal-teardown-native.v4'
SOURCE = ROOT / 'src/x86_owner_terminal_teardown_v4.hepta'
SOURCE_SHA256 = '5fb06ec3a5c2088ea1decfee52c0db95f0e4f4785cb9a00a08e28a62fe2480f1'
EXPORTS = prior.EXPORTS + ['f36']
OLD_CORE, CORE_END = 110571, 113865
SCRATCH_OFFSET, GUARD_LOW_OFFSET, GUARD_HIGH_OFFSET = 211296, 211280, 211312
GUARD_LOW, GUARD_HIGH = 0x123456780badcafe, 0x87654321c001d00d
MAX_BASE = 0x400000 - GUARD_HIGH_OFFSET - 8
BODIES = {
    'f36': (110571, 111460, '88eff34c86c8cee6530f15725b4dfb93568ddf5d140bd0d4a5d07886a433c97d'),
    'f37': (111460, 113865, 'd428a5eeae50e997e31cd796bc422fbbb406fb440cc7048c4de31893752d99b4'),
}
OFFSETS = dict(prior.OFFSETS, **{name: row[0] for name, row in BODIES.items()})
CALLS = {
    'f36': [(0x1b071, 'f37'), (0x1b1c9, 'f32'), (0x1b279, 'f37')],
    'f37': [(at, 'f7') for at in (0x1b607, 0x1b684, 0x1b701, 0x1b84d, 0x1b89b, 0x1ba58, 0x1bad5)],
}
RETURNS = {'f36': [0x1b2eb, 0x1b313, 0x1b33b, 0x1b363],
           'f37': [0x1bc78, 0x1bca0, 0x1bcc8]}
SIDT_OFFSET = 0x1b80c
WRAPPER = ('554889e54881eca00000004889f848898560ffffff4889f048898570ffffff4889d048898580ffffff'
           '4889c848898590ffffff4c89c0488985a0ffffff4c89c8488985b0ffffff488dbd60ffffff'
           '488db5c0ffffffe8ceedffff488b85c0ffffffc9c3')


def source():
    old, _ = prior.source()
    raw = SOURCE.read_bytes()
    require(sha(raw) == SOURCE_SHA256, 'IDTR admission source changed')
    before, after = release.functions(old), release.functions(raw)
    require(list(after) == ['f' + str(number) for number in range(38)] and
            all(after[name] == body for name, body in before.items()), 'Complete v3 function body changed')
    require(raw.startswith((release.HEADER + 'exports(' + ','.join(EXPORTS) + ')\n').encode()),
            'IDTR admission exports changed')
    require(after['f37'].count(b'x86.idtr.store(') == 1 and
            raw.count(b'x86.idtr.store(') == 1, 'Expected exactly one new native SIDT source site')
    return raw, dict(schema='heptakernel.owner-terminal-teardown-source.v4',
        source=dict(bytes=len(raw), sha256=sha(raw)), original_v3=dict(bytes=len(old), sha256=sha(old)),
        functions=38, exports=EXPORTS, unchanged_original_functions=36,
        appended_functions={name: dict(bytes=len(after[name]), sha256=sha(after[name])) for name in BODIES},
        public_contract='native IDTR admission, unchanged f32, native IDTR postcheck',
        public_statuses=dict(success=0, precondition_refusal=1, partial_or_postcheck_failure=2),
        private_statuses=dict(match=0, unsafe_before_sidt=1, idtr_or_postcheck_mismatch=2),
        idtr=dict(base='CR3+16384', limit=4095, stored_bytes=10, scratch_bytes=16,
                  scratch_offset=SCRATCH_OFFSET, high_scratch_padding_bytes=6,
                  guard_offsets=[GUARD_LOW_OFFSET, GUARD_HIGH_OFFSET], guards=[GUARD_LOW, GUARD_HIGH],
                  maximum_cr3_base=MAX_BASE, complete_guard_end_at_most=0x400000),
        caller_premises=['fixed BSP and frozen loaded image', 'control-stack pivot before f36',
                         'independent fixed scratch and guards are mapped and owned',
                         'code arguments are exact loaded text symbols'],
        loaded_idtr_is_no_longer_a_caller_premise=True,
        initial_six_frame_release_qualified=False, physical_reclamation_qualified=False)


def sources():
    result = prior.sources()
    for path in (Path(__file__), SOURCE):
        result[str(path.resolve())] = identity(path)
    return result


def parent(receipt):
    value = prior.verify(json.loads(read(receipt)))
    require(read(value['compiler_input']) == prior.SOURCE.read_bytes(), 'V3 compiler input changed')
    aliases = dict(value['symbol_renames'])
    aliases.update(f36='hia_owner_terminal_detach_idtr_v4', f37='hia_owner_terminal_idtr_admit_v4')
    require(len(aliases) == len(set(aliases.values())) == 38, 'IDTR admission aliases collide')
    return value, aliases


def binding(raw, aliased, old_raw, aliases):
    result = owner.object_binding(raw, aliased, EXPORTS, aliases)
    result.update(declared_alias_count=38, internal_function_count_from_source=38)
    before, after = owner.elf_object(old_raw), owner.elf_object(raw)
    old, text = before['sections']['.text']['data'], after['sections']['.text']['data']
    a, b = before['symbols'], after['symbols']
    require(set(a) == set(prior.EXPORTS) and set(b) == set(EXPORTS), 'IDTR export inventory differs')
    require(min(row['value'] for row in a.values()) == OLD_CORE and
            min(row['value'] for row in b.values()) == CORE_END, 'IDTR internal body boundary differs')
    require(text[:OLD_CORE] == old[:OLD_CORE], 'Complete v3 native core changed')
    bodies, calls = {}, {}
    for name, (start, end, digest) in BODIES.items():
        body = text[start:end]
        require(sha(body) == digest and body[:7] == bytes.fromhex('554889e54881ec'),
                'IDTR admission native body changed: ' + name)
        frame = struct.unpack_from('<I', body, 7)[0]
        require(all(start < at < end and text[at - 1:at + 1] == b'\xc9\xc3' for at in RETURNS[name]),
                'IDTR native return site changed')
        bodies[name] = dict(offset=start, bytes=end-start, sha256=digest, frame_bytes=frame,
            argument_rbp_offset=-frame, result_rbp_offset=512-frame, return_offsets=RETURNS[name])
        calls[name] = []
        for at, target in CALLS[name]:
            require(start <= at < end-4 and text[at] == 0xe8 and
                    at + 5 + struct.unpack_from('<i', text, at+1)[0] == OFFSETS[target],
                    'IDTR admission internal call differs')
            calls[name].append(dict(call_offset=at, return_offset=at+5, target_function=target,
                target_offset=OFFSETS[target], instruction_hex=text[at:at+5].hex()))
    require(text[SIDT_OFFSET:SIDT_OFFSET+6] == bytes.fromhex('0f010a0faef0'),
            'Actual SIDT [RDX] and following MFENCE changed')
    delta, preserved = CORE_END - OLD_CORE, {}
    for name in prior.EXPORTS:
        require(b[name] == dict(a[name], value=a[name]['value']+delta), 'V3 public wrapper ABI changed')
        old_bytes, where, target = release.wrapper_call(old, a[name])
        new_bytes, new_where, new_target = release.wrapper_call(text, b[name])
        expected = bytearray(old_bytes)
        struct.pack_into('<i', expected, where+1, target-(b[name]['value']+where+5))
        require(new_bytes == expected and where == new_where and target == new_target,
                'V3 wrapper changed beyond its direct-call displacement')
        preserved[name] = dict(old_offset=a[name]['value'], new_offset=b[name]['value'],
                              bytes=b[name]['size'], internal_body_offset=target)
    wrapper, _, target = release.wrapper_call(text, b['f36'])
    require(wrapper == bytes.fromhex(WRAPPER) and target == OFFSETS['f36'] and
            b['f36']['value'] == len(old)+delta and b['f36']['value']+b['f36']['size'] == len(text),
            'New six-argument native wrapper or text suffix changed')
    result.update(original_v3_core=dict(bytes=OLD_CORE, sha256=sha(old[:OLD_CORE]), preserved=True),
        new_internal_core=dict(offset=OLD_CORE, bytes=delta, sha256=sha(text[OLD_CORE:CORE_END])),
        old_wrapper_offset_delta=delta, old_wrappers=preserved, internal_body_offsets=OFFSETS,
        native_bodies=bodies, internal_calls=calls,
        sidt=dict(instruction_offset=SIDT_OFFSET, next_instruction_offset=SIDT_OFFSET+3,
                  instruction_hex='0f010a', operand_register='rdx', descriptor_bytes=10,
                  scratch_bytes=16, scratch_offset=SCRATCH_OFFSET),
        new_changing_destinations=['fixed independent IDTR descriptor scratch; first 10 bytes only'],
        native_idtr_admission_implemented=True, live_idtr_execution_qualified=False,
        stack_pivot_in_hia=False, physical_reclamation_qualified=False)
    return result


def build(compiler_dir, teardown_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), actual_compiler_executions=0,
        guest_executions=0, native_target_executions=0, privileged_host_calls=0, runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance='HOLD', initial_six_frame_release_qualified=False,
        physical_reclamation_qualified=False, stack_pivot_in_hia=False, loaded_idtr_observed_in_hia=False,
        native_idtr_admission_implemented=True)
    try:
        report.update(teardown_report=identity(teardown_report), source_inputs=sources())
        previous, aliases = parent(report['teardown_report'])
        raw, proof = source()
        report.update(owner_report=previous['owner_report'], quiet_report=previous['quiet_report'],
            release_report=previous['release_report'], qualification=owner.qualification(compiler_dir),
            source_functions=38, source_exports=EXPORTS, composition=proof, symbol_renames=aliases)
        (output / 'compiler.hepta').write_bytes(raw)
        report['compiler_input'] = identity(output / 'compiler.hepta')
        records = []
        report['compilations'] = records
        for number in (1, 2):
            command = [report['qualification']['compiler']['path']]
            observed = subprocess.run(command, input=raw, capture_output=True, env={'PATH': ''},
                                      cwd=output, timeout=60)
            obj, err = output / f'raw-{number}.o', output / f'compile-{number}.stderr'
            obj.write_bytes(observed.stdout)
            err.write_bytes(observed.stderr)
            records.append(dict(command=command, environment={'PATH': ''}, cwd=str(output),
                returncode=observed.returncode, object=identity(obj), stderr=identity(err)))
            report['actual_compiler_executions'] += 1
            require(observed.returncode == 0 and not observed.stderr, 'Locked compiler refused IDTR admission')
        require(read(records[0]['object']) == read(records[1]['object']), 'Native compilation is not reproducible')
        tool = shutil.which('objcopy')
        require(tool is not None, 'objcopy is required')
        report['objcopy'] = identity(tool)
        obj = output / 'owner-terminal-teardown-idtr.o'
        command = release.alias_command(report['objcopy']['path'], aliases, records[0]['object']['path'], str(obj))
        observed = subprocess.run(command, capture_output=True, cwd=output, timeout=60)
        stdout, stderr = output / 'alias.stdout', output / 'alias.stderr'
        stdout.write_bytes(observed.stdout)
        stderr.write_bytes(observed.stderr)
        report['alias_command'] = dict(command=command, cwd=str(output), returncode=observed.returncode,
                                       stdout=identity(stdout), stderr=identity(stderr))
        require(observed.returncode == 0 and not observed.stdout and not observed.stderr, 'Native alias failed')
        report['object'] = identity(obj)
        report['object_binding'] = binding(read(records[0]['object']), read(report['object']),
                                           read(previous['compilations'][0]['object']), aliases)
        report['status'] = 'COMPILED'
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')
    return report


def verify(report):
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'COMPILED', 'Expected compiled v4 IDTR object')
    require(report['source_functions'] == 38 and report['source_exports'] == EXPORTS and
            report['actual_compiler_executions'] == 2, 'IDTR source or compiler inventory differs')
    require(all(type(report[key]) is int and report[key] == 0 for key in
                ('guest_executions', 'native_target_executions', 'privileged_host_calls')) and
            all(report[key] is False for key in ('runtime_qualified', 'default_profile_changed',
                'initial_six_frame_release_qualified', 'physical_reclamation_qualified',
                'stack_pivot_in_hia', 'loaded_idtr_observed_in_hia')) and
            report['native_idtr_admission_implemented'] is True and report['full_linux_acceptance'] == 'HOLD',
            'Unsupported native IDTR qualification scope')
    require(report['source_inputs'] == sources(), 'IDTR source inventory changed')
    previous, aliases = parent(report['teardown_report'])
    raw, proof = source()
    require(all(report[key] == previous[key] for key in ('owner_report', 'quiet_report', 'release_report')) and
            report['composition'] == proof and report['symbol_renames'] == aliases,
            'IDTR ancestry or source composition changed')
    require(report['qualification'] == owner.qualification(report['qualification']['directory']),
            'Locked compiler qualification changed')
    require(read(report['compiler_input']) == raw, 'Saved IDTR compiler input changed')
    records = report['compilations']
    require(len(records) == 2, 'Expected two actual native compilations')
    for row in records:
        require(row['command'] == [report['qualification']['compiler']['path']] and
                row['environment'] == {'PATH': ''} and row['cwd'] == report['output'] and
                row['returncode'] == 0 and not read(row['stderr']), 'Compiler observation changed')
    objects = [read(row['object']) for row in records]
    require(objects[0] == objects[1], 'Repeated IDTR native object differs')
    read(report['objcopy'])
    row = report['alias_command']
    require(row['command'] == release.alias_command(report['objcopy']['path'], aliases,
                records[0]['object']['path'], report['object']['path']) and row['cwd'] == report['output'] and
            row['returncode'] == 0 and not read(row['stdout']) and not read(row['stderr']),
            'IDTR alias observation changed')
    require(report['object_binding'] == binding(objects[0], read(report['object']),
                read(previous['compilations'][0]['object']), aliases), 'IDTR native preservation binding changed')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'teardown-report', 'output', 'verify'):
        parser.add_argument('--'+name, type=Path)
    args = parser.parse_args()
    if args.verify:
        require(not (args.compiler_dir or args.teardown_report or args.output), 'Conflicting verify options')
        result = verify(args.verify)
    else:
        require(args.compiler_dir and args.teardown_report and args.output, 'Explicit native build inputs required')
        result = build(args.compiler_dir, args.teardown_report, args.output)
    print(json.dumps(dict(status=result['status'], object=result['object'],
                         object_binding=result['object_binding']), sort_keys=True))


if __name__ == '__main__':
    main()
