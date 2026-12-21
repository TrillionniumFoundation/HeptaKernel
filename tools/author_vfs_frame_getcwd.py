"""Author a reversible fixed-root getcwd frame candidate; --preview never writes."""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_frame_bridge.hepta'
ABI = ROOT / 'compatibility/x86-vfs-frame-bridge-abi.json'
COMPONENT_SOURCE = ROOT / 'src/x86_vfs_getcwd.hepta'
COMPONENT_ABI = ROOT / 'compatibility/native-vfs-getcwd-abi.json'
PREVIOUS_AUTHOR = ROOT / 'tools/author_vfs_frame_newfstatat.py'
BASE_SOURCE_SHA256 = '3b39c55491cd1e379b5bb16aa58b29da483040a6719bc625ab7cd672941b0d1c'
BASE_ABI_SHA256 = '354783b4dda29c384615ae30479be8707ffc9a7a7c577a217dc3ba6a6dfdc7b8'
BASE_BYTES = 160632
COMPONENT_SOURCE_SHA256 = '725710b924ec4413d9c1dbe38a11583b5802d6ad0fcec12855bdbea9b999d671'
COMPONENT_ABI_SHA256 = '10b5d3975b80a1de120b83befa3ff52d948f2252a8ddf0c914751a0252cdda3f'
PREVIOUS_AUTHOR_SHA256 = '89485735e002e899a77474727633674c40f6dd6776d41be32d089fe5186d4f51'
BASE_SCHEMA = 'heptakernel.x86-vfs-frame-bridge-abi.v3'
SCHEMA = 'heptakernel.x86-vfs-frame-bridge-abi.v4'
WRAPPER = 'native_vfs_frame_bridge'
COMPONENT_HEADER = (b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
                    b'exports(native_vfs_getcwd)\n')
OLD_SELECTOR = (b'  branch path_selected path_stat_packet(path_raw,path_user,path_context) '
                b'dispatch(path_raw,path_user,path_context)\n')
NEW_SELECTOR = (b'  branch path_selected path_stat_packet(path_raw,path_user,path_context) '
                b'getcwd_number(path_raw,path_user,path_context,path_number)\n')
INSERT_AT = b'block exit_begin(exit_begin_context:mutbuf,exit_begin_number:u64)\n'
GETCWD_BLOCKS = b'''block getcwd_number(cwd_raw:mutbuf,cwd_user:mutbuf,cwd_context:mutbuf,cwd_number:u64)
  cwd_syscall:u64 = const() {"value":79}
  cwd_selected:bool = compare.eq(cwd_number,cwd_syscall)
  branch cwd_selected getcwd(cwd_raw,cwd_user,cwd_context) dispatch(cwd_raw,cwd_user,cwd_context)
block getcwd(getcwd_raw:mutbuf,getcwd_user:mutbuf,getcwd_context:mutbuf)
  getcwd_saved_at:usize = const() {"value":13536}
  getcwd_saved_size:usize = const() {"value":128}
  getcwd_saved:readbuf = borrow.read_range(getcwd_context,getcwd_saved_at,getcwd_saved_size)
  getcwd_result:u64 = call(getcwd_saved,getcwd_user) {"function":"native_vfs_getcwd"}
  _ = loan.end(getcwd_saved)
  jump prepare_result(getcwd_raw,getcwd_context,getcwd_result)
'''
ADDED_FIELDS = ('getcwd_authoring', 'getcwd_owner', 'runtime_qualified')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def canonical_contract(raw, label):
    require(isinstance(raw, bytes), f'{label} must be bytes')
    contract = json.loads(raw)
    require(isinstance(contract, dict) and encoded(contract) == raw, f'{label} is not canonical JSON')
    return contract


def functions(raw):
    rows = list(re.finditer(rb'^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?^end\n', raw, re.M | re.S))
    require(bool(rows), 'source contains no complete functions')
    result = {row[1].decode(): row[0] for row in rows}
    require(len(rows) == len(result), 'duplicate function name')
    require(raw[:rows[0].start()] + b''.join(result.values()) == raw, 'text outside complete functions')
    return result


def blocks(function):
    rows = list(re.finditer(rb'^block ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?(?=^block |^end\n)',
                           function, re.M | re.S))
    result = {row[1].decode(): row[0] for row in rows}
    require(bool(rows) and len(rows) == len(result), 'missing or duplicate block')
    require(function.split(b'\n', 1)[0] + b'\n' + b''.join(result.values()) + b'end\n' == function,
            'text outside complete blocks')
    return result


def shape(raw):
    available = functions(raw)
    return dict(bytes=len(raw), functions=len(available),
                blocks=sum(len(blocks(body)) for body in available.values()),
                operation_and_terminator_lines=len(re.findall(rb'^  \S', raw, re.M)))


def counts(raw):
    available = functions(raw)
    imports = re.findall(rb'^import ([A-Za-z_][A-Za-z_0-9]*)\(', raw, re.M)
    exports = re.findall(rb'^exports\(([^\n]+)\)\n', raw, re.M)
    require(len(exports) == 1, 'expected one public export declaration')
    exported = exports[0].split(b',')
    calls = re.findall(rb'"function":"([^"]+)"', raw)
    local = {name.encode() for name in available}
    require(len(set(imports)) == len(imports) and len(set(exported)) == len(exported),
            'duplicate public declaration')
    require(set(exported) <= local and set(imports).isdisjoint(local), 'invalid public symbol binding')
    require(set(calls) <= local | set(imports), 'unresolved call target')
    return dict(exports=[name.decode() for name in exported], imports=[name.decode() for name in imports],
                public_abi_records=len(exported) + len(imports),
                external_call_sites=sum(name in imports for name in calls),
                local_call_sites=sum(name in local for name in calls), static_call_sites=len(calls))


def component_body(source, raw_abi):
    require(sha(source) == COMPONENT_SOURCE_SHA256, 'standalone getcwd source pin differs')
    require(sha(raw_abi) == COMPONENT_ABI_SHA256, 'standalone getcwd ABI pin differs')
    contract = canonical_contract(raw_abi, 'component ABI')
    require(source.startswith(COMPONENT_HEADER), 'standalone getcwd header differs')
    body = source[len(COMPONENT_HEADER):]
    available = functions(body)
    require(list(available) == ['native_vfs_getcwd', 'getcwd_read_word'] and
            b''.join(available.values()) == body, 'standalone getcwd function set differs')
    require(contract['source_sha256'] == sha(source) and contract['source'] == str(COMPONENT_SOURCE.relative_to(ROOT)),
            'standalone source/ABI binding differs')
    require(contract['arguments'] == ['saved:readbuf', 'user:mutbuf'] and
            contract['root_bytes'] == [128, 4096] and contract['result'] == 'u64', 'standalone roots/result differ')
    require(contract['expected_native_record'] == dict(kind=2, parameters=[6, 7], result=1, effects=14,
            register_words=4, calls=0, contract=1), 'standalone native ABI differs')
    require(contract['syscalls'] == [79] and contract['syscall_number_low32'] and
            contract['scope']['fixed_cwd'] == '/' and not contract['runtime_qualified'], 'standalone scope differs')
    measured = shape(source)
    require(contract['shape'] == dict(functions=measured['functions'], blocks=measured['blocks'],
            operation_and_terminator_lines=measured['operation_and_terminator_lines'],
            source_bytes=measured['bytes']), 'standalone source counts differ')
    return body


def restore_source(current, body):
    if sha(current) == BASE_SOURCE_SHA256:
        predecessor = current
    else:
        require(current.endswith(body), 'candidate lacks the exact standalone body suffix')
        edited = current[:-len(body)]
        require(edited.count(NEW_SELECTOR) == edited.count(GETCWD_BLOCKS) == 1 and
                OLD_SELECTOR not in edited, 'candidate route/borrow delta differs')
        predecessor = edited.replace(GETCWD_BLOCKS, b'', 1).replace(NEW_SELECTOR, OLD_SELECTOR, 1)
    require(len(predecessor) == BASE_BYTES and sha(predecessor) == BASE_SOURCE_SHA256,
            'exact frame predecessor pin differs')
    return predecessor


def restore_abi(current):
    contract = canonical_contract(current, 'frame ABI')
    if sha(current) == BASE_ABI_SHA256:
        return contract
    require(contract.get('schema') == SCHEMA and all(name in contract for name in ADDED_FIELDS),
            'candidate ABI schema or author fields differ')
    restored = deepcopy(contract)
    restored['shape'] = restored['getcwd_authoring']['predecessor_shape']
    for name in ADDED_FIELDS:
        del restored[name]
    restored.update(schema=BASE_SCHEMA, source_sha256=BASE_SOURCE_SHA256)
    require(sha(encoded(restored)) == BASE_ABI_SHA256, 'exact frame predecessor ABI pin differs')
    return restored


def read_inputs():
    require(sha(PREVIOUS_AUTHOR.read_bytes()) == PREVIOUS_AUTHOR_SHA256, 'previous author pattern pin differs')
    return dict(current=SOURCE.read_bytes(), current_abi=ABI.read_bytes(),
                component_source=COMPONENT_SOURCE.read_bytes(), component_abi=COMPONENT_ABI.read_bytes())


def compose(current=None, current_abi=None, component_source=None, component_abi=None):
    supplied = (current, current_abi, component_source, component_abi)
    if all(value is None for value in supplied):
        return compose(**read_inputs())
    require(all(isinstance(value, bytes) for value in supplied), 'provide all four source/ABI byte inputs')
    body = component_body(component_source, component_abi)
    predecessor = restore_source(current, body)
    base_contract = restore_abi(current_abi)
    base_abi = encoded(base_contract)
    require(sha(base_abi) == BASE_ABI_SHA256 and base_contract['schema'] == BASE_SCHEMA and
            base_contract['source_sha256'] == sha(predecessor) and base_contract['shape'] == shape(predecessor),
            'predecessor source/ABI/count binding differs')
    require(not any(name in base_contract for name in ADDED_FIELDS), 'predecessor already declares getcwd author fields')
    old_functions, added_functions = functions(predecessor), functions(body)
    require(set(old_functions).isdisjoint(added_functions), 'getcwd function collision')
    wrapper = old_functions[WRAPPER]
    require(wrapper.count(OLD_SELECTOR) == wrapper.count(INSERT_AT) == 1 and
            NEW_SELECTOR not in wrapper and GETCWD_BLOCKS not in wrapper, 'predecessor insertion anchors differ')
    replacement = wrapper.replace(OLD_SELECTOR, NEW_SELECTOR, 1).replace(INSERT_AT, GETCWD_BLOCKS + INSERT_AT, 1)
    source = predecessor.replace(wrapper, replacement, 1) + body
    available = functions(source)
    require(list(available) == list(old_functions) + list(added_functions), 'candidate function order differs')
    retained = {name: original for name, original in old_functions.items() if name != WRAPPER}
    require(all(available[name] == original for name, original in retained.items()) and
            all(available[name] == original for name, original in added_functions.items()), 'retained function changed')
    old_blocks, new_blocks = blocks(wrapper), blocks(replacement)
    require(set(new_blocks) == set(old_blocks) | {'getcwd_number', 'getcwd'}, 'candidate block set differs')
    require(all(new_blocks[name] == original for name, original in old_blocks.items() if name != 'path_stat_number'),
            'existing frame block changed')
    require(new_blocks['path_stat_number'] == old_blocks['path_stat_number'].replace(OLD_SELECTOR, NEW_SELECTOR, 1),
            'path metadata predicate changed')
    header = predecessor[:predecessor.index(b'fn ')]
    require(source[:source.index(b'fn ')] == header, 'public profile/exports/imports changed')
    before_counts, after_counts = counts(predecessor), counts(source)
    for name in ('exports', 'imports', 'public_abi_records', 'external_call_sites'):
        require(before_counts[name] == after_counts[name], f'public source count changed: {name}')
    measured = shape(source)
    require(measured['bytes'] < 1048576 and measured['functions'] < 128 and
            measured['blocks'] < 1536 and measured['operation_and_terminator_lines'] < 8192,
            'candidate exceeds existing source bounds')
    contract = deepcopy(base_contract)
    contract.update(schema=SCHEMA, source_sha256=sha(source), shape=measured, runtime_qualified=False,
        getcwd_authoring=dict(predecessor_source_sha256=BASE_SOURCE_SHA256, predecessor_source_bytes=BASE_BYTES,
            predecessor_abi_sha256=BASE_ABI_SHA256, predecessor_shape=deepcopy(base_contract['shape']),
            pattern_author=str(PREVIOUS_AUTHOR.relative_to(ROOT)), pattern_author_sha256=PREVIOUS_AUTHOR_SHA256,
            pattern_author_executed=False, exact_inverse_recovers_complete_source_and_abi=True,
            replaced_selector_before_sha256=sha(OLD_SELECTOR), replaced_selector_after_sha256=sha(NEW_SELECTOR),
            inserted_blocks_sha256=sha(GETCWD_BLOCKS), complete_component_body_sha256=sha(body),
            unchanged_previous_function_count=len(retained),
            unchanged_previous_functions={name: sha(original) for name, original in retained.items()},
            unchanged_previous_blocks=[name for name in old_blocks if name != 'path_stat_number'],
            source_counts_before=before_counts, source_counts_after=after_counts,
            source_shape_delta={name: measured[name] - base_contract['shape'][name] for name in measured},
            graph_expectations_inherited=True, native_compilations=0, native_calls=0, guest_boots=0,
            execution_qualified=False, runtime_integrated=False),
        getcwd_owner=dict(source=str(COMPONENT_SOURCE.relative_to(ROOT)), source_sha256=COMPONENT_SOURCE_SHA256,
            abi=str(COMPONENT_ABI.relative_to(ROOT)), abi_sha256=COMPONENT_ABI_SHA256,
            local_function='native_vfs_getcwd', complete_functions=len(added_functions),
            original_body_unchanged=True, complete_body_sha256=sha(body), syscall_number=79,
            syscall_number_low32=True, selection_after='path_stat_number', selection_before='dispatch',
            exact_root_bytes=[128, 4096], result='u64', saved_context_view=dict(offset=13536, bytes=128, readonly=True),
            same_user_view=True, saved_loan_ends_before_prepare_result=True, result_path='prepare_result',
            raw_result_offset=112, full64_component_result_retained=True, public_frame_result='u32 adapter status',
            packet_provider_calls=0, canonical_state_accesses=0, stage_arena_accesses=0, process_record_writes=0,
            fixed_user_window=[0x600000, 0x601000], output_bytes=2, success_result=2,
            caller_preconditions=dict(cwd_is_existing_immutable_resident_root=True, fixed_cwd='/',
                accessible_roots=True, nonaliasing_roots=True, exclusive_stable_snapshot=True),
            raw_frame_validation_unchanged=True, stopped_process_checks_unchanged=True,
            all_non79_routes_preserved=True, new_privileged_or_transport_operations=0,
            runtime_integrated=False, usercopy_integrated=False, chdir=False, mounts=False))
    require(restore_source(source, body) == predecessor and restore_abi(encoded(contract)) == base_contract,
            'candidate inverse does not recover exact predecessor')
    if current == predecessor:
        require(current_abi == base_abi, 'predecessor source requires predecessor ABI')
    else:
        require(current == source and current_abi == encoded(contract), 'candidate differs from deterministic author output')
    return source, contract


def inverse(current, current_abi, component_source=None, component_abi=None):
    component_source = COMPONENT_SOURCE.read_bytes() if component_source is None else component_source
    component_abi = COMPONENT_ABI.read_bytes() if component_abi is None else component_abi
    source, contract = compose(current, current_abi, component_source, component_abi)
    require(current == source and current_abi == encoded(contract), 'inverse requires the complete candidate pair')
    body = component_body(component_source, component_abi)
    return restore_source(source, body), encoded(restore_abi(current_abi))


def patch_text(inputs, source, contract):
    require(compose(**inputs) == (source, contract), 'patch candidate differs from deterministic author output')
    patch = ['*** Begin Patch']
    for path, before, after in ((SOURCE, inputs['current'], source), (ABI, inputs['current_abi'], encoded(contract))):
        if before != after:
            patch.extend((f'*** Update File: {path.relative_to(ROOT).as_posix()}', '@@'))
            patch.extend('-' + line for line in before.decode().splitlines())
            patch.extend('+' + line for line in after.decode().splitlines())
    patch.append('*** End Patch')
    return '\n'.join(patch) + '\n' if len(patch) > 2 else ''


def apply_candidate(inputs, source, contract):
    patch = patch_text(inputs, source, contract)
    require(read_inputs() == inputs, 'author inputs changed before apply')
    if patch:
        subprocess.run(['/usr/local/bin/apply_patch'], input=patch, text=True, cwd=ROOT,
                       capture_output=True, check=True)
    after = read_inputs()
    require(after['current'] == source and after['current_abi'] == encoded(contract) and
            after['component_source'] == inputs['component_source'] and after['component_abi'] == inputs['component_abi'],
            'author apply readback differs')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--preview', action='store_true', help='validate and describe the candidate without writes')
    modes.add_argument('--check', action='store_true', help='require both generated files already equal the candidate')
    args = parser.parse_args(argv)
    inputs = read_inputs()
    source, contract = compose(**inputs)
    installed = inputs['current'] == source and inputs['current_abi'] == encoded(contract)
    if args.check:
        require(installed, 'getcwd frame candidate is not applied; use --preview for the pending author layer')
    elif not args.preview:
        apply_candidate(inputs, source, contract)
        installed = True
    if args.preview or args.check:
        require(read_inputs() == inputs, 'author inputs changed during read-only checking')
    summary = dict(status='PASS', mode='preview' if args.preview else 'check' if args.check else 'apply',
        candidate_installed=installed, generated_files_written=not (args.preview or args.check) and bool(patch_text(inputs, source, contract)),
        proposed_source_sha256=sha(source), proposed_abi_sha256=sha(encoded(contract)), proposed_abi_bytes=len(encoded(contract)),
        shape=contract['shape'], exact_predecessor_inverse=True, native_compilations=0, native_calls=0,
        guest_boots=0, runtime_qualified=False, runtime_integrated=False, full_linux_acceptance='HOLD')
    print(json.dumps(summary, sort_keys=True))
    return summary


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
