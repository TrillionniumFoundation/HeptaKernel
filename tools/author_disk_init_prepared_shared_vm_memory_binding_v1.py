#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive complete prepared cold-memory validators from pinned predecessor functions."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Prepared memory derivation requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
OUTPUT = 'tools/disk_init_prepared_shared_vm_memory_binding_v1.py'
PAGING = 'tools/disk_init_paging_config_binding_v1.py'
MEMORY = 'tools/disk_init_umask_runtime109_binding_v1.py'
PINS = {
    PAGING: '17980299af137d682068036f26541da69cbe4af1d5f52fcfc4499deb15d1b2f5',
    MEMORY: 'dcaab03703c0ba4559e03c9607751c760a26a997c4c82b4c8cef9ae6a7609592',
}
EDITS = {
    'configuration_binding': (PAGING, [
        ('encoded = retained.call_encoding(symbols)', 'encoded = configuration_encoding(symbols)', 1),
        ('header = retained.initialized_header(symbols)', 'header = shared_header(symbols)', 1),
        ('coordinator = original.anon_start_binding(linked, boot, symbols)',
         'coordinator = prepared.binding(linked, boot, symbols)', 1),
        ('native_export=retained.EXPORT,', 'native_export=CONFIG_EXPORT,', 1),
        ('before_original_anon_start=True,', 'before_prepared_anon_start=True,', 1),
        ('original_anon_start_binding=coordinator,', 'prepared_anon_start_binding=coordinator,', 1),
    ]),
    'retained_call_binding': (MEMORY, []),
    'paging_configuration_binding': (MEMORY, [
        ('assert not {PAGING_EXPORT,retained.EXPORT}',
         'assert not {PAGING_EXPORT,retained.EXPORT,CONFIG_EXPORT}', 1),
    ]),
    'binding': (MEMORY, [
        ('else "native_disk_init_umask_frame_v1" if name=="bridge" else target)',
         'else "native_disk_init_umask_frame_v1" if name=="bridge" else COLD_EXPORT if name=="anon_init" else target)', 1),
        ('old_exports={*native.EXPORTS.values(),retained.EXPORT,PAGING_EXPORT}',
         'old_exports={EXPORT_REPLACEMENTS.get(name,name) for name in {*native.EXPORTS.values(),retained.EXPORT,PAGING_EXPORT}}', 1),
        ('changed_original_call_targets=["memory","bridge"],all_other_23_call_targets_retained=True,',
         'changed_original_call_targets=["memory","bridge","anon_init"],all_other_22_call_targets_retained=True,', 1),
    ]),
}

HEADER = '''#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generated complete prepared cold-memory binding; do not edit by hand.

This post-reset recovery retains every predecessor assertion through exact
function inverses. Its shared-v2 post-call value model corrects the old R2
report's v1-header metadata. It requires a new source identity and new report.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Prepared memory binding requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_umask_runtime109_binding_v1 as previous
import disk_init_prepared_shared_vm_boot_binding_v1 as prepared
import author_disk_init_prepared_shared_vm_memory_binding_v1 as author

original, paging, retained = previous.original, previous.paging, previous.retained
elf, native, sha = original.elf, original.native, original.sha
_sha, _identity = previous._sha, previous._identity
EXPORT = COMMIT_EXPORT = previous.COMMIT_EXPORT
PAGING_EXPORT = previous.PAGING_EXPORT
CONFIG_EXPORT, COLD_EXPORT = prepared.author.CONFIG, prepared.author.COLD
SCHEMA = 'heptakernel.prepared-shared-vm-memory-binding.v1'
PAGING_SCHEMA = 'heptakernel.prepared-shared-vm-paging-binding.v1'
RETAINED_SCHEMA = 'heptakernel.prepared-shared-vm-configuration-binding.v1'
EXPORT_REPLACEMENTS = {
    'native_disk_init_anon_init': 'native_disk_init_prepared_shared_anon_init_v1',
    'native_disk_init_anon_syscall': 'native_disk_init_prepared_shared_anon_syscall_v1',
    'native_disk_init_anon_start': COLD_EXPORT,
}
CALLS = dict(previous.CALLS)
assert CALLS['anon_init'] == 'native_disk_init_anon_start'
CALLS['anon_init'] = COLD_EXPORT
ALIASES = ('initial_context', 'initialized_header', 'physical_views', 'call_binding',
           'paging_start_binding', 'paging_binding', 'pages_start_alias_binding',
           'memory_commit_call_binding', 'memory_start_binding', 'pmm_binding',
           'user_memory_claim_binding', 'initial_startup', '_initial_loaded_memory')
for _name in ALIASES:
    globals()[_name] = getattr(previous, _name)


def configuration_encoding(symbols):
    records = prepared.call_encoding(symbols)
    names = ('shared-config-arguments', 'anon_config-call', 'anon_config-full64-status')
    result = [(address, raw) for name, address, raw in records if name in names]
    assert len(result) == 3
    assert [name for name, _, _ in records if name in names] == list(names)
    return result


def shared_header(symbols):
    """Expected v2 words after HIA success, without claiming native execution."""
    words = list(retained.initialized_header(symbols))
    assert len(words) == 32 and words[:2] == [int.from_bytes(b'HKVMC001', 'little'), 1]
    updates = {0: int.from_bytes(b'HKVMC002', 'little'), 1: 2, 23: 752, 24: 8736,
               25: 16928, 26: 2048, 27: 24576, 28: 0x40008000,
               29: 0x40048000, 30: 5184, 31: 0}
    for index, value in updates.items():
        words[index] = value
    return words


def source_derivation():
    proof = author.check()
    prior = previous.source_derivation()
    expected = dict(previous.CALLS)
    expected['anon_init'] = COLD_EXPORT
    assert list(CALLS.items()) == list(expected.items()) and len(CALLS) == 25
    assert CALLS is not previous.CALLS and CALLS is not original.CALLS
    assert original is previous.original and paging is previous.paging and retained is previous.retained
    assert elf is original.elf and native is original.native and sha is original.sha
    assert (EXPORT, COMMIT_EXPORT, PAGING_EXPORT) == (previous.EXPORT, previous.COMMIT_EXPORT, previous.PAGING_EXPORT)
    assert (CONFIG_EXPORT, COLD_EXPORT) == (prepared.author.CONFIG, prepared.author.COLD)
    for name in ALIASES:
        assert globals()[name] is getattr(previous, name), ('retained function identity', name)
    for caller, name, value in (
        (retained_call_binding, 'CALLS', CALLS),
        (configuration_binding, 'configuration_encoding', configuration_encoding),
        (configuration_binding, 'shared_header', shared_header),
        (configuration_binding, 'prepared', prepared),
        (paging_configuration_binding, 'configuration_binding', configuration_binding),
        (paging_configuration_binding, 'retained_call_binding', retained_call_binding),
        (binding, 'paging_configuration_binding', paging_configuration_binding),
        (binding, 'memory_commit_call_binding', previous.memory_commit_call_binding),
    ):
        assert caller.__globals__[name] is value
    return dict(proof, retained_original_validator_derivation=prior,
        prepared_boot_source_inputs=prepared.source_binding(),
        original_paging_loader_memory_guards_retained=True,
        original_validators_modified=False, actual_image_byte_normalization=False,
        shared_v2_expected_post_call_header=True, old_R2_v1_header_model_metadata_corrected=True)


'''

TAIL = '''

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-only', action='store_true')
    parser.add_argument('--linked', type=Path)
    parser.add_argument('--boot', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.source_only:
        assert not args.linked and not args.boot
        report = source_derivation()
    else:
        assert args.linked and args.boot
        report = binding(args.linked, args.boot)
    if args.output:
        with args.output.open('x') as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write('\\n')
    print(json.dumps({name: report[name] for name in ('schema', 'status')}))


if __name__ == '__main__':
    main()
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def function(source, name):
    nodes = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(nodes) == 1
    return ast.get_source_segment(source, nodes[0])


def generated():
    sources = {}
    for name, digest in PINS.items():
        raw = (ROOT / name).read_bytes()
        assert sha(raw) == digest, ('frozen source changed', name)
        sources[name] = raw.decode()
    blocks, rows = [], []
    for name, (path, changes) in EDITS.items():
        before = function(sources[path], name)
        after = before
        for old, new, count in changes:
            assert old and new and old != new and type(count) is int and count > 0
            assert after.count(old) == count, ('forward count', name, old)
            after = after.replace(old, new)
        inverse = after
        for old, new, count in reversed(changes):
            assert inverse.count(new) == count, ('inverse count', name, new)
            inverse = inverse.replace(new, old)
        assert inverse == before
        blocks.append(after)
        rows.append(dict(function=name, original=path, original_sha256=sha(before.encode()),
            derived_sha256=sha(after.encode()), explicit_edits=len(changes), complete_function_inverse=True,
            changes=[dict(original=old, derived=new, occurrences=count) for old, new, count in changes]))
    raw = (HEADER + '\n\n\n'.join(blocks) + TAIL).encode()
    ast.parse(raw)
    return raw, rows


def check():
    raw, rows = generated()
    assert (ROOT / OUTPUT).read_bytes() == raw
    return dict(schema='heptakernel.prepared-shared-vm-memory-derivation.v1', status='SOURCE_DERIVATION_PASS',
        derived_source=OUTPUT, derived_bytes=len(raw), derived_sha256=sha(raw),
        original_sources=dict(PINS), functions=rows, complete_function_inverses=True,
        reconstructed_after_tmpfs_reset=True, original_R2_source_identity_claimed=False,
        guest_executions=0, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    if not args.check:
        raw, _ = generated()
        (ROOT / OUTPUT).write_bytes(raw)
    print(json.dumps(check(), sort_keys=True))


if __name__ == '__main__':
    main()
