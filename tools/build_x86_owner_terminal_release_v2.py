#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile an integrated HIA quiet-admission -> unchanged lease release object."""
from __future__ import annotations
import argparse, hashlib, json, re, shutil, struct, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_x86_owner_current_frame_v1 as owner
import build_x86_owner_terminal_quiet_v1 as quiet

SCHEMA = 'heptakernel.owner-terminal-release-native.v2'
SOURCE = ROOT / 'src/x86_owner_terminal_release_v2.hepta'
SOURCE_SHA256 = 'f6cde6c1a5b4c0d960520d95e111f1f882e618b8ef8914c011c0df84b037455c'
OWNER_INPUT_SHA256 = '96ca08f63d9eac16ad67b7a625e0a7445c1bc4d967e97db8f2f34df3c9f3b299'
OLD_CORE_BYTES = 93472
QUIET_CORE_BYTES = 2579
RELEASE_BODY_BYTES = 367
RELEASE_BODY_SHA256 = 'edabf797a79610dc3b858ab152511a0bec6fe575c006722e4a1c1fc7c2329c66'
OLD_EXPORTS = ['f0','f1','f2','f3','f4','f17','f19','f21','f22','f25','f26','f27']
EXPORTS = OLD_EXPORTS + ['f29','f30']
HEADER = 'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n'
RELEASE = '''fn f30(v0:u64,v1:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)
block start(v0:u64,v1:u64)
  v2:u64 = call() {"function":"f29"}
  v3:u64 = const() {"value":0}
  v4:bool = compare.eq(v2,v3)
  branch v4 release(v0,v1) no()
block release(v5:u64,v6:u64)
  v7:u64 = const() {"value":1}
  v8:u64 = call(v5,v6,v7) {"function":"f21"}
  ret(v8)
block no()
  v9:u64 = const() {"value":0}
  ret(v9)
end
'''
require, identity, read = quiet.require, quiet.identity, quiet.read


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def functions(raw):
    """Keep complete typed function records, including all labels and operands."""
    text = raw.decode('ascii')
    records = re.findall(r'(?ms)^(fn (f[0-9]+)\([^\n]*\n.*?^end\n)', text)
    require(len(records) == len({name for _, name in records}), 'Duplicate source function')
    body = ''.join(record for record, _ in records)
    require(text == '\n'.join(text.split('\n')[:2]) + '\n' + body,
            'Unmodeled text outside source functions')
    return {name: record.encode('ascii') for record, name in records}


def compose(owner_input, quiet_input):
    require(sha(owner_input) == OWNER_INPUT_SHA256, 'Normalized owner source changed')
    require(sha(quiet_input) == quiet.SOURCE_SHA256, 'Qualified quiet source changed')
    old, observed = functions(owner_input), functions(quiet_input)
    require(list(old) == ['f' + str(n) for n in range(28)], 'Original owner inventory changed')
    require(list(observed) == ['f1', 'f0'], 'Quiet source inventory changed')
    require(owner_input.startswith((HEADER + 'exports(' + ','.join(OLD_EXPORTS) + ')\n').encode()),
            'Original owner exports changed')
    require(quiet_input.startswith((HEADER + 'exports(f0)\n').encode()), 'Quiet header changed')
    bank = observed['f1'].replace(b'fn f1(', b'fn f28(', 1)
    probe = observed['f0'].replace(b'fn f0(', b'fn f29(', 1).replace(
        b'"function":"f1"', b'"function":"f28"')
    candidate = ((HEADER + 'exports(' + ','.join(EXPORTS) + ')\n').encode() +
                 b''.join(old.values()) + bank + probe + RELEASE.encode())
    records = functions(candidate)
    require(list(records) == ['f' + str(n) for n in range(31)] and
            all(records[name] == raw for name, raw in old.items()), 'Owner body preservation failed')
    require(bank.replace(b'fn f28(', b'fn f1(', 1) == observed['f1'] and
            probe.replace(b'fn f29(', b'fn f0(', 1).replace(
                b'"function":"f28"', b'"function":"f1"') == observed['f0'],
            'Quiet renaming inverse failed')
    proof = dict(schema='heptakernel.owner-terminal-release-composition.v2',
        normalized_owner=dict(bytes=len(owner_input), sha256=sha(owner_input)),
        quiet_source=dict(bytes=len(quiet_input), sha256=sha(quiet_input)),
        candidate=dict(bytes=len(candidate), sha256=sha(candidate)),
        unchanged_owner_functions={name: dict(bytes=len(raw), sha256=sha(raw)) for name, raw in old.items()},
        quiet_function_renames={'f1':'f28','f0':'f29'}, quiet_internal_call_rename={'f1':'f28'},
        complete_quiet_inverse=True, exports=EXPORTS, functions=31, release_calls=['f29','f21'],
        release_operation=1, release_requires_quiet_result=0,
        nonzero_quiet_returns_zero_without_lease_call=True, native_executions=0)
    return candidate, proof


def canonical_source():
    original = owner.alpha.SOURCE.read_bytes()
    require(sha(original) == owner.alpha.SOURCE_SHA256, 'Frozen owner source changed')
    normalized, _ = owner.alpha.normalize(original.decode('ascii'))
    normalized, _ = owner.admission.remove_empty_lines(normalized)
    source, proof = compose(normalized.encode('ascii'), quiet.SOURCE.read_bytes())
    require(SOURCE.read_bytes() == source and sha(source) == SOURCE_SHA256,
            'Integrated HIA source differs from exact composition')
    return source, proof


def sources():
    paths = [Path(__file__), SOURCE, quiet.SOURCE, owner.alpha.SOURCE,
             Path(owner.__file__), Path(quiet.__file__), Path(owner.admission.__file__),
             Path(owner.alpha.__file__), Path(owner.bootstrap.__file__), owner.bootstrap.LOCK,
             owner.LINK, ROOT / 'compatibility/x86-native-owner-current-frame-v1-abi.json']
    return {str(path.resolve()): identity(path) for path in paths}


def parents(owner_row, quiet_row):
    previous = owner.verify(json.loads(read(owner_row)))
    observer = quiet.verify(json.loads(read(quiet_row)))
    require(previous['source_exports'] == OLD_EXPORTS, 'Owner export inventory changed')
    candidate, proof = compose(read(previous['compiler_input']), read(observer['compiler_input']))
    require((candidate, proof) == canonical_source(), 'Parent source receipts differ from repository')
    aliases = dict(previous['symbol_renames'])
    aliases.update(f28='hia_owner_terminal_bank_scan_private', f29='hia_owner_terminal_quiet',
                   f30='hia_owner_terminal_release')
    require(len(set(aliases.values())) == 31, 'Native aliases collide')
    return previous, observer, candidate, proof, aliases


def wrapper_call(text, entry):
    start, size = entry['value'], entry['size']
    require(size >= 39 and start + size <= len(text), 'Wrapper leaves machine text')
    raw = text[start:start + size]
    offset = size - 14
    require(raw[offset] == 0xe8 and raw[-9:] == bytes.fromhex('488b85c0ffffffc9c3'),
            'Locked wrapper call/return ABI changed')
    target = start + offset + 5 + struct.unpack_from('<i', raw, offset + 1)[0]
    require(0 <= target < start, 'Wrapper target leaves preceding internal core')
    return raw, offset, target


def object_binding(raw, aliased, previous_raw, quiet_raw, aliases):
    binding = owner.object_binding(raw, aliased, EXPORTS, aliases)
    binding.update(declared_alias_count=31, internal_function_count_from_source=31)
    parsed, previous, observer = [owner.elf_object(value) for value in (raw, previous_raw, quiet_raw)]
    text, old, probe = [value['sections']['.text']['data'] for value in (parsed, previous, observer)]
    old_entries, entries = previous['symbols'], parsed['symbols']
    require(set(old_entries) == set(OLD_EXPORTS) and set(entries) == set(EXPORTS), 'Native symbol inventory changed')
    require(min(row['value'] for row in old_entries.values()) == OLD_CORE_BYTES and
            min(row['value'] for row in observer['symbols'].values()) == QUIET_CORE_BYTES,
            'Qualified internal core boundary changed')
    require(text[:OLD_CORE_BYTES] == old[:OLD_CORE_BYTES], 'Complete old native core changed')
    quiet_end = OLD_CORE_BYTES + QUIET_CORE_BYTES
    require(text[OLD_CORE_BYTES:quiet_end] == probe[:QUIET_CORE_BYTES], 'Complete quiet native core changed')
    new_core_end = quiet_end + RELEASE_BODY_BYTES
    require(min(row['value'] for row in entries.values()) == new_core_end, 'Unexpected inserted native body')
    body = text[quiet_end:new_core_end]
    require(sha(body) == RELEASE_BODY_SHA256, 'Locked f30 native admission/control-flow body changed')
    delta = new_core_end - OLD_CORE_BYTES
    preserved = {}
    for name in OLD_EXPORTS:
        before, after = old_entries[name], entries[name]
        require(after == dict(before, value=before['value'] + delta), 'Old wrapper geometry or ABI changed')
        old_bytes, offset, old_target = wrapper_call(old, before)
        new_bytes, new_offset, new_target = wrapper_call(text, after)
        expected = bytearray(old_bytes)
        struct.pack_into('<i', expected, offset + 1, old_target - (after['value'] + offset + 5))
        require(new_bytes == expected and offset == new_offset and old_target == new_target,
                'Old wrapper differs beyond displacement retargeting')
        preserved[name] = dict(old_offset=before['value'], new_offset=after['value'], bytes=after['size'],
                               internal_body_offset=new_target, only_call_displacement_changed=True)
    _, _, f29 = wrapper_call(text, entries['f29'])
    _, _, f30 = wrapper_call(text, entries['f30'])
    _, _, old_quiet = wrapper_call(probe, observer['symbols']['f0'])
    require(f29 == OLD_CORE_BYTES + old_quiet == 94059 and f30 == quiet_end == 96051,
            'New wrapper targets differ')
    old_quiet_wrapper = probe[observer['symbols']['f0']['value']:]
    new_quiet_wrapper, qoff, _ = wrapper_call(text, entries['f29'])
    expected = bytearray(old_quiet_wrapper)
    struct.pack_into('<i', expected, qoff + 1, f29 - (entries['f29']['value'] + qoff + 5))
    require(new_quiet_wrapper == expected, 'Quiet public wrapper ABI changed')
    new_release_wrapper, _, _ = wrapper_call(text, entries['f30'])
    require(new_release_wrapper == bytes.fromhex(
        '554889e54881ec600000004889f8488985a0ffffff4889f0488985b0ffffff'
        '488dbda0ffffff488db5c0ffffffe82afaffff488b85c0ffffffc9c3'),
        'Integrated two-argument public wrapper ABI changed')
    require(entries['f29']['value'] == len(old) + delta and
            entries['f30']['value'] == entries['f29']['value'] + entries['f29']['size'] and
            len(text) == entries['f30']['value'] + entries['f30']['size'],
            'Unexpected native wrapper gap or trailing text')
    f21 = preserved['f21']['internal_body_offset']
    calls = {}
    for name, relative, target in (('quiet',64,f29),('release',285,f21)):
        at = f30 + relative
        require(text[at] == 0xe8 and at + 5 + struct.unpack_from('<i', text, at + 1)[0] == target,
                'Integrated native call target changed')
        calls[name] = dict(call_offset=at, return_offset=at + 5, target_offset=target,
                           instruction_hex=text[at:at + 5].hex())
    # The complete pinned body binds zero comparison, conditional jump, private
    # bank copies, operation=1, both return paths and both internal calls.
    binding.update(old_native_core=dict(bytes=OLD_CORE_BYTES, sha256=sha(old[:OLD_CORE_BYTES]), preserved=True),
        quiet_native_core=dict(offset=OLD_CORE_BYTES, bytes=QUIET_CORE_BYTES,
                               sha256=sha(probe[:QUIET_CORE_BYTES]), preserved=True),
        old_wrappers=preserved, old_wrapper_offset_delta=delta,
        internal_body_offsets=dict(f21=f21, f28=OLD_CORE_BYTES, f29=f29, f30=f30),
        f30_calls=calls, f30_body=dict(offset=f30, bytes=len(body), sha256=sha(body)),
        private_call_banks=dict(frame_bytes=752, argument_rbp_offset=-752,
                                result_rbp_offset=-240, argument_slots_used=3, slot_bytes=16),
        integrated_quiet_before_release=True, runtime_qualified=False)
    return binding


def alias_command(tool, aliases, original, final):
    command = [tool]
    for name in sorted(aliases, key=lambda item: int(item[1:])):
        command.extend(['--redefine-sym', name + '=' + aliases[name]])
    return command + [original, final]


def build(compiler_dir, owner_report, quiet_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), actual_compiler_executions=0,
        guest_executions=0, native_target_executions=0, privileged_host_calls=0,
        runtime_qualified=False, default_profile_changed=False, full_linux_acceptance='HOLD',
        initial_six_frame_release_qualified=False, physical_reclamation_qualified=False)
    try:
        report.update(owner_report=identity(owner_report), quiet_report=identity(quiet_report), source_inputs=sources())
        previous, observer, source, proof, aliases = parents(report['owner_report'], report['quiet_report'])
        report.update(qualification=owner.qualification(compiler_dir), composition=proof, symbol_renames=aliases,
                      source_functions=31, source_exports=EXPORTS)
        (output / 'compiler.hepta').write_bytes(source)
        report['compiler_input'] = identity(output / 'compiler.hepta')
        records = []
        report['compilations'] = records
        for number in (1, 2):
            command = [report['qualification']['compiler']['path']]
            result = subprocess.run(command, input=source, capture_output=True, env={'PATH':''}, cwd=output, timeout=60)
            obj, err = output / f'raw-{number}.o', output / f'compile-{number}.stderr'
            obj.write_bytes(result.stdout)
            err.write_bytes(result.stderr)
            records.append(dict(command=command, environment={'PATH':''}, cwd=str(output),
                                returncode=result.returncode, object=identity(obj), stderr=identity(err)))
            report['actual_compiler_executions'] += 1
            require(result.returncode == 0 and not result.stderr, 'Locked compiler refused integrated release')
        require(read(records[0]['object']) == read(records[1]['object']), 'Native compilation is not reproducible')
        tool = shutil.which('objcopy')
        require(tool is not None, 'objcopy is required')
        report['objcopy'] = identity(tool)
        obj = output / 'owner-terminal-release.o'
        command = alias_command(report['objcopy']['path'], aliases, records[0]['object']['path'], str(obj))
        result = subprocess.run(command, capture_output=True, cwd=output, timeout=60)
        stdout, stderr = output / 'alias.stdout', output / 'alias.stderr'
        stdout.write_bytes(result.stdout)
        stderr.write_bytes(result.stderr)
        report['alias_command'] = dict(command=command, cwd=str(output), returncode=result.returncode,
                                       stdout=identity(stdout), stderr=identity(stderr))
        require(result.returncode == 0 and not result.stdout and not result.stderr, 'Native alias failed')
        report['object'] = identity(obj)
        report['object_binding'] = object_binding(read(records[0]['object']), read(report['object']),
            read(previous['compilations'][0]['object']), read(observer['compilations'][0]['object']), aliases)
        report['status'] = 'COMPILED'
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def verify(report):
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'COMPILED', 'Expected integrated native object')
    require(report['actual_compiler_executions'] == 2 and report['source_functions'] == 31 and
            report['source_exports'] == EXPORTS, 'Integrated native inventory changed')
    require(all(report[key] == 0 for key in ('guest_executions','native_target_executions','privileged_host_calls'))
            and all(report[key] is False for key in ('runtime_qualified','default_profile_changed',
                'initial_six_frame_release_qualified','physical_reclamation_qualified')) and
            report['full_linux_acceptance'] == 'HOLD', 'Unsupported integrated component scope')
    require(report['source_inputs'] == sources(), 'Integrated source inventory changed')
    previous, observer, source, proof, aliases = parents(report['owner_report'], report['quiet_report'])
    require(report['composition'] == proof and report['symbol_renames'] == aliases, 'Composition receipt changed')
    require(report['qualification'] == owner.qualification(report['qualification']['directory']),
            'Locked base compiler qualification changed')
    require(read(report['compiler_input']) == source, 'Saved integrated compiler input changed')
    records = report['compilations']
    require(len(records) == 2, 'Expected two native compiler invocations')
    for row in records:
        require(row['command'] == [report['qualification']['compiler']['path']] and
                row['environment'] == {'PATH':''} and row['cwd'] == report['output'] and
                row['returncode'] == 0 and not read(row['stderr']), 'Compiler observation changed')
    raw = [read(row['object']) for row in records]
    require(raw[0] == raw[1], 'Repeated native object changed')
    read(report['objcopy'])
    row = report['alias_command']
    require(row['command'] == alias_command(report['objcopy']['path'], aliases, records[0]['object']['path'],
            report['object']['path']) and row['cwd'] == report['output'] and row['returncode'] == 0 and
            not read(row['stdout']) and not read(row['stderr']), 'Actual alias operation changed')
    require(report['object_binding'] == object_binding(raw[0], read(report['object']),
        read(previous['compilations'][0]['object']), read(observer['compilations'][0]['object']), aliases),
        'Integrated whole native binding changed')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path)
    parser.add_argument('--owner-report', type=Path)
    parser.add_argument('--quiet-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    options = (args.compiler_dir,args.owner_report,args.quiet_report,args.output)
    if args.verify:
        require(not any(options), '--verify cannot be combined with build options')
        result = verify(args.verify)
    else:
        require(all(options), 'Explicit compiler, owner, quiet and output inputs required')
        result = build(*options)
    print(json.dumps(dict(status=result['status'], object=result['object'],
                          object_binding=result['object_binding']), sort_keys=True))


if __name__ == '__main__':
    main()
