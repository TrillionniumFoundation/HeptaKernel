#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author one-call owned pathname capture to private exec preparation.

This source author does not run a compiler, machine code, or a guest. The entire
frozen pathname capture body is retained under private names. Its current u64
return and its same-call immutable binding go directly to the original ordinary
prepare adapter, inside disjoint regions of one exclusively owned workspace.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec pathname preparation authoring requires assertions')

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_exec_path_prepare_v1.hepta'
ABI = ROOT / 'compatibility/disk-init-exec-path-prepare-v1-abi.json'
CAPTURE = 'src/disk_init_exec_path_capture_v1.hepta'
CAPTURE_ABI = 'compatibility/disk-init-exec-path-capture-v1-abi.json'
PREPARE = 'src/disk_init_exec_capture_prepare_v1.hepta'
PREPARE_ABI = 'compatibility/disk-init-exec-capture-prepare-v1-abi.json'
EXPORT = 'native_disk_init_exec_path_prepare_v1'
PROVIDER = 'native_disk_init_exec_capture_prepare_v1'
PROFILE = 'hepta.hia.program.userviews.v1'
RAW_BYTES, CONTEXT_BYTES = 160, 122880
CAPTURE_BYTES, BINDING_BYTES, PACKET_BYTES = 132096, 131848, 390704
PACKET_AT, WORK_BYTES = CAPTURE_BYTES, CAPTURE_BYTES + PACKET_BYTES
READY_WORDS = (123040, 131912, PACKET_AT)
U64 = (1 << 64) - 1
PINS = {
    CAPTURE: '85d6ff9ecc052ed33450dfb3b8c7ce5443d5bd1b631055a3ba5b8acaf3a04e4e',
    CAPTURE_ABI: 'cfea457afd371c34debcdd3b35d2cd287ca518fd8cf1f7704089fa35e6f02831',
    PREPARE: '684c63c39cd4b82345ba5a9c279d69ab539d73f7e003f07bf0ba3de3aead6264',
    PREPARE_ABI: 'e916a30fe304ae79211e619b08b1f25a705b0cbe69c071b8823f5fa4b8abc2ce',
}
NAMES = (
    'native_disk_init_exec_path_capture_v1', 'epc_invalidate', 'epc_initialize',
    'epc_path', 'epc_stat', 'epc_select', 'epc_vectors', 'epc_input_copy',
    'epc_inside_copy', 'epc_raw_equal', 'epc_owned_capture', 'epc_owned_copy',
    'epc_owned_vector', 'epc_owned_read', 'epc_owned_word', 'epc_owned_put',
    'epc_owned_snapshot', 'epc_owned_string_size', 'epc_owned_save_string',
)
PRIVATE = {name: 'epp_' + name for name in NAMES}
ORIGINAL_IMPORTS = (
    'import native_disk_init_usercopy_plan(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)',
    'import native_disk_init_usercopy(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)',
    'import native_vfs_path_stat_root(readbuf,mutbuf,readbuf) -> (u64) effects(read,write,trap)',
)
NEW_IMPORT = 'import ' + PROVIDER + '(u64,readbuf,mutbuf) -> (u64) effects(read,write,trap)'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def function(source, name):
    found = re.findall(rb'^fn ' + name.encode() + rb'\([\s\S]*?^end\n', source, re.M)
    require(len(found) == 1, 'Expected one complete function: ' + name)
    return found[0]


def renamed(source, mapping):
    for old, new in mapping.items():
        source = source.replace(('fn ' + old + '(').encode(), ('fn ' + new + '(').encode())
        source = source.replace(('"function":"' + old + '"').encode(),
                                ('"function":"' + new + '"').encode())
    return source


class Text:
    def __init__(self):
        self.lines, self.serial = [], 0

    def line(self, text):
        self.lines.append(text)

    def value(self, kind, expression):
        self.serial += 1
        name = 'epp_v' + str(self.serial)
        self.line('  ' + name + ':' + kind + ' = ' + expression)
        return name

    def op(self, kind, name, *args):
        return self.value(kind, name + '(' + ','.join(args) + ')')

    def c(self, value, kind='usize'):
        return self.value(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))

    def call(self, kind, name, *args):
        return self.value(kind, 'call(' + ','.join(args) + ') ' +
                          json.dumps({'function': name}, separators=(',', ':')))

    def clear(self, workspace):
        for at in READY_WORDS:
            self.call('u32', PRIVATE['epc_owned_put'], workspace, self.c(at, 'u64'), self.c(0, 'u64'))

    def borrow(self, kind, root, offset, size):
        operation = 'borrow.read_range' if kind == 'readbuf' else 'borrow.mut_range'
        return self.op(kind, operation, root, self.c(offset), self.c(size))

    def text(self):
        return ('\n'.join(self.lines) + '\n').encode()


def wrapper():
    t = Text()
    t.line('fn ' + EXPORT + '(raw:readbuf,context:readbuf,workspace:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(raw:readbuf,context:readbuf,workspace:mutbuf)')
    valid = t.op('bool', 'compare.eq', t.op('usize', 'buffer.len', 'workspace'), t.c(WORK_BYTES))
    t.line('  branch ' + valid + ' admitted(raw,context,workspace) invalid()')
    t.line('block admitted(a_raw:readbuf,a_context:readbuf,a_work:mutbuf)')
    t.clear('a_work')
    capture = t.borrow('mutbuf', 'a_work', 0, CAPTURE_BYTES)
    capture_status = t.call('u64', PRIVATE[NAMES[0]], 'a_raw', 'a_context', capture)
    t.line('  _ = loan.end(' + capture + ')')
    binding = t.borrow('readbuf', 'a_work', 0, BINDING_BYTES)
    packet = t.borrow('mutbuf', 'a_work', PACKET_AT, PACKET_BYTES)
    status = t.call('u64', PROVIDER, capture_status, binding, packet)
    t.line('  _ = loan.end(' + packet + ')')
    t.line('  _ = loan.end(' + binding + ')')
    okay = t.op('bool', 'compare.eq', status, t.c(0, 'u64'))
    t.line('  branch ' + okay + ' done() refused(a_work,' + status + ')')
    t.line('block refused(r_work:mutbuf,r_status:u64)')
    t.clear('r_work')
    negative = t.op('bool', 'compare.ge', 'r_status', t.c(1 << 63, 'u64'))
    normalized = t.op('u64', 'select', negative, 'r_status', t.c((-5) & U64, 'u64'))
    t.line('  ret(' + normalized + ')')
    t.line('block done()')
    t.line('  ret(' + t.c(0, 'u64') + ')')
    t.line('block invalid()')
    t.line('  ret(' + t.c((-22) & U64, 'u64') + ')')
    t.line('end')
    return t.text()


def verify_inverse(source, original):
    header, body = original.split(b'fn ', 1)
    expected_header = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + NAMES[0] + ')\n' +
                       '\n'.join(ORIGINAL_IMPORTS) + '\n').encode()
    require(header == expected_header, 'Original capture header or import authority changed')
    found = tuple(n.decode() for n in re.findall(rb'^fn ([A-Za-z0-9_]+)\(', original, re.M))
    require(found == NAMES, 'Complete capture function inventory changed')
    inverse = {new: old for old, new in PRIVATE.items()}
    recovered = header + b''.join(renamed(function(source, PRIVATE[name]), inverse) for name in NAMES)
    require(recovered == original, 'Complete original capture source inverse differs')
    require(b'fn ' + body == b''.join(function(original, name) for name in NAMES),
            'Original body contains unaccounted bytes')
    return {name: {'private': PRIVATE[name], 'original_sha256': sha(function(original, name)),
                   'derived_sha256': sha(function(source, PRIVATE[name]))} for name in NAMES}


def compose():
    for path, digest in PINS.items():
        require(sha((ROOT / path).read_bytes()) == digest, 'Pinned source changed: ' + path)
    original = (ROOT / CAPTURE).read_bytes()
    header = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n' +
              '\n'.join(ORIGINAL_IMPORTS + (NEW_IMPORT,)) + '\n').encode()
    source = header + wrapper() + b''.join(renamed(function(original, name), PRIVATE) for name in NAMES)
    lineage = verify_inverse(source, original)
    available = re.findall(rb'^fn ([A-Za-z0-9_]+)\(', source, re.M)
    require(len(available) == 20 and len(set(available)) == 20, 'Changed function inventory')
    imports = re.findall(rb'^import ([A-Za-z0-9_]+)\(', source, re.M)
    calls = re.findall(rb'"function":"([^"]+)"', source)
    require(set(calls) <= set(available) | set(imports), 'Unresolved call')
    require(all(calls.count(name) == 1 for name in imports), 'Changed external call inventory')
    require(not any(token in source for token in (b'x86.', b'borrow.address', b'atomic')),
            'Unexpected hardware instruction or raw address authority')
    capture_contract = json.loads((ROOT / CAPTURE_ABI).read_bytes())
    prepare_contract = json.loads((ROOT / PREPARE_ABI).read_bytes())
    require(capture_contract['exact_root_bytes'] == [RAW_BYTES, CONTEXT_BYTES, CAPTURE_BYTES], 'Capture shape changed')
    require(prepare_contract['exact_root_bytes'] == [BINDING_BYTES, PACKET_BYTES], 'Prepare shape changed')
    require(prepare_contract['capture_current_status_first'] and prepare_contract['consumer_requires_current_status_zero'],
            'Prepare no longer admits the current capture return first')
    contract = dict(
        schema='heptakernel.disk-init-exec-path-prepare-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source), profile=PROFILE,
        export=EXPORT, parameters=['readbuf', 'readbuf', 'mutbuf'], result='u64',
        effects=['privilege', 'read', 'write', 'trap'], machine_argument_words=6,
        exact_root_bytes=[RAW_BYTES, CONTEXT_BYTES, WORK_BYTES],
        workspace=dict(capture=[0, CAPTURE_BYTES], binding=[0, BINDING_BYTES],
            capture_suffix=[BINDING_BYTES, CAPTURE_BYTES - BINDING_BYTES],
            prepare_packet=[PACKET_AT, PACKET_BYTES], ready_words=list(READY_WORDS),
            disjoint_binding_and_packet=True, same_allocation_for_entire_call=True,
            external_raw_context_and_workspace_must_not_overlap=True),
        imports=dict(retained_lines=list(ORIGINAL_IMPORTS), ordinary_prepare_line=NEW_IMPORT,
            retained_privileged_import_allowlist_unchanged=True, new_privileged_imports=0),
        source_lineage=dict(pinned_inputs=PINS, retained_functions=lineage,
            complete_original_capture_source_inverse=True, old_sources_unchanged=True,
            original_capture_header_and_imports_checked=True, author_emits_machine_code=False),
        handoff=dict(capture_entry=PRIVATE[NAMES[0]], capture_calls=1, prepare_entry=PROVIDER,
            prepare_calls=1, current_capture_return_bits=64, current_return_passed_without_cast=True,
            intermediate_external_callback=False, binding_becomes_readonly_before_prepare=True,
            all_capture_loans_ended_before_prepare=True, all_prepare_loans_ended_before_invalidation=True,
            pathname_selection_from_same_capture_call=True, externally_supplied_capture_status=False,
            old_prepare_header_window_generation_and_packet_checks_unchanged=True,
            prepare_ready_magic=prepare_contract['ready_magic'],
            prepare_ready_owned_by_original_compact_prepare=True,
            immutable_owned_workspace_through_return_required=True),
        ordering=['workspace_extent', 'clear_three_ready_words', 'one_owned_path_capture',
            'end_mutable_capture_loan', 'readonly_binding_and_disjoint_packet_loans',
            'prepare_with_current_full_width_status', 'end_prepare_loans',
            'success_or_clear_three_ready_words'],
        errors=dict(invalid_output_extent=-22, invalid_output_extent_writes=0,
            invalid_raw_context_or_number='original capture returns -22, then original prepare propagates it',
            negative_prepare_result='preserve full u64 two-complement representation',
            unexpected_positive_prepare_result=-5, ready_words_zero_after_admitted_failure=True,
            no_reads_from_original_raw_or_context_by_wrapper=True,
            raw_and_context_readonly=True, scratch_not_rolled_back=True),
        shape=dict(functions=20, imports=4, source_bytes=len(source),
            wrapper_bytes=len(wrapper()), wrapper_sha256=sha(wrapper()),
            expected_external_call_relocations=4, expected_abi_records=5),
        scope=dict(source_only=True, private_prepare=True, live_image_publication=False,
            default_runtime_adopted=False, runtime_qualified=False, full_linux_acceptance='HOLD',
            new_wrapper_stack_frame=True, combined_graph_stack_bound='NOT_EXECUTED',
            old_capture_and_prepare_stack_bounds_cannot_be_added_without_new_analysis=True,
            whole_combined_graph_compilation_link_and_execution='NOT_EXECUTED',
            physical_copy_transport_qualification='NOT_EXECUTED', compiler_invocations=0,
            native_subject_calls=0, guest_executions=0),
    )
    return source, contract


def check():
    source, contract = compose()
    require(SOURCE.read_bytes() == source, 'Frozen generated HIA source differs')
    require(ABI.read_bytes() == encoded(contract), 'Frozen generated ABI differs')
    return dict(status='SOURCE_REPLAY_PASS', source_sha256=sha(source), source_bytes=len(source),
                abi_sha256=sha(encoded(contract)), abi_bytes=len(encoded(contract)),
                functions=20, retained_functions=19, imports=4, compiler_invocations=0,
                native_subject_calls=0, guest_executions=0, runtime_qualified=False,
                full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args(argv)
    source, contract = compose()
    if args.write:
        require(not SOURCE.exists() and not ABI.exists(), 'Never overwrite frozen generated files')
        SOURCE.parent.mkdir(parents=True, exist_ok=True)
        ABI.parent.mkdir(parents=True, exist_ok=True)
        with SOURCE.open('xb') as handle:
            handle.write(source)
        with ABI.open('xb') as handle:
            handle.write(encoded(contract))
    print(json.dumps(check(), sort_keys=True))


if __name__ == '__main__':
    main()
