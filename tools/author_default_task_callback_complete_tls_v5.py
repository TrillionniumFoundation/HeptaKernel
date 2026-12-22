#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author COMPLETE with the original NONBLOCK end's preserved bridge result."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_default_task_callback_tls_v4 as prior

SOURCE = ROOT / 'src/default_task_callback_complete_tls_v5.hepta'
ABI = ROOT / 'compatibility/default-task-callback-complete-tls-v5-abi.json'
COMPLETE = 'native_default_task_callback_complete_tls_v5'
EXPORTS = (COMPLETE,)
IMPORTS = prior.IMPORTS[:3]
MAGIC = int.from_bytes(b'DTCBRC05', 'little')
sha = lambda value: hashlib.sha256(value).hexdigest()


def once(raw, old, new):
    assert raw.count(old) == 1, old
    return raw.replace(old, new)


def compose():
    old_source, old_contract = prior.compose()
    assert prior.SOURCE.read_bytes() == old_source
    assert prior.ABI.read_bytes() == (json.dumps(old_contract, sort_keys=True, indent=2) + '\n').encode()
    functions = prior.authority.prior.functions(old_source)
    complete = functions[prior.COMPLETE]
    complete = once(complete, ('fn ' + prior.COMPLETE + '(').encode(), ('fn ' + COMPLETE + '(').encode())
    complete = once(complete, ('tls_v40:u64 = const() {"value":' + str(prior.MAGIC) + '}').encode(),
                    ('tls_v40:u64 = const() {"value":' + str(MAGIC) + '}').encode())
    complete = once(complete, b'tls_v44:u64 = const() {"value":4}', b'tls_v44:u64 = const() {"value":5}')
    complete = once(complete,
        b'branch tls_v75 nonblock(b_tls_r,b_tls_a,b_tls_p) refused(tls_v73)',
        b'branch tls_v75 bridge_width(b_tls_r,b_tls_a,b_tls_p) refused(tls_v73)')
    begin = complete.index(b'block nonblock(')
    end = complete.index(b'block bridge_width(', begin)
    removed = complete[begin:end]
    assert removed.count(b'block ') == 1 and b'compare.eq(tls_v77,tls_v78)' in removed
    complete = complete[:begin] + complete[end:]
    complete = once(complete,
        b'branch tls_v83 classify(b_bridge_width_r,b_bridge_width_a,b_bridge_width_p,tls_v81) protocol()',
        b'branch tls_v83 nonblock(b_bridge_width_r,b_bridge_width_a,b_bridge_width_p,tls_v81) protocol()')
    added = b'''block nonblock(cb5_r:readbuf,cb5_a:mutbuf,cb5_p:mutbuf,cb5_bridge:u64)
  cb5_offset:usize = const() {"value":48}
  cb5_status:u64 = call(cb5_r,cb5_offset) {"function":"cb4_read"}
  cb5_equal:bool = compare.eq(cb5_status,cb5_bridge)
  branch cb5_equal classify(cb5_r,cb5_a,cb5_p,cb5_bridge) nonblock_mismatch(cb5_status)
block nonblock_mismatch(cb5_error:u64)
  cb5_zero:u64 = const() {"value":0}
  cb5_is_zero:bool = compare.eq(cb5_error,cb5_zero)
  branch cb5_is_zero protocol() refused(cb5_error)
'''
    anchor = b'block classify('
    assert complete.count(anchor) == 1
    complete = complete.replace(anchor, added + anchor)
    selected = ('cb4_read', 'cb4_mut_read', 'cb4_exit_frame_equal')
    bodies = b''.join(functions[name] for name in selected) + complete
    mapping = {name: name.replace('cb4_', 'cb5_') for name in selected}
    renamed = re.sub(rb'\bcb4_(?:read|mut_read|exit_frame_equal)\b',
        lambda match: mapping[match.group().decode()].encode(), bodies)
    header = 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(' + COMPLETE + ')\n'
    header += ''.join('import ' + name + '(' + args + ') -> (u64) effects(' + effects + ')\n'
                      for name, args, effects in IMPORTS)
    source = header.encode() + renamed
    assert len(prior.authority.prior.functions(source)) == 4
    assert not any(token in source for token in (b'x86.', b'buffer.address', b'borrow.address', b'mmio.', b'atomic.'))
    nonblock_path = ROOT / 'compatibility/disk-init-nonblock-abi.json'
    nonblock = json.loads(nonblock_path.read_bytes())
    nonblock_source = ROOT / nonblock['source']
    assert sha(nonblock_source.read_bytes()) == nonblock['source_sha256']
    contract = copy.deepcopy(old_contract)
    for name in ('return_contract', 'preserved_callback_finish', 'helper_derivations'):
        del contract[name]
    contract.update(schema='heptakernel.default-task-callback-complete-tls-v5-abi.v1', version=5,
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source),
        exports=[dict(name=COMPLETE, parameters=[6, 7, 7], root_bytes=[256, 1408, 4096], result=1, effects=14)],
        imports=[dict(name=name, parameters=args.split(','), effects=effects.split(','), result='u64')
                 for name, args, effects in IMPORTS],
        roots=dict(authority=1408, parent_status_supervisor_alias=4096),
        preserved_v4=dict(source=str(prior.SOURCE.relative_to(ROOT)), source_sha256=sha(old_source),
            abi_sha256=sha(prior.ABI.read_bytes()), return_entry_unchanged=prior.RETURN,
            supersedes_complete_only=prior.COMPLETE),
        original_nonblock=dict(source=str(nonblock_source.relative_to(ROOT)), source_sha256=sha(nonblock_source.read_bytes()),
            abi=str(nonblock_path.relative_to(ROOT)), abi_sha256=sha(nonblock_path.read_bytes()),
            end='native_disk_init_nonblock_end', bridge_parameter='u32', result='u64',
            successful_end_preserves_zero_extended_bridge=True),
        derivation=dict(unchanged_helpers=list(selected), old_complete_sha256=sha(functions[prior.COMPLETE]),
            removed_zero_only_block_sha256=sha(removed), added_equality_blocks_sha256=sha(added),
            original_provider_calls_unchanged=[name for name, _, _ in IMPORTS]))
    contract['receipt'].update(magic=MAGIC, version=5)
    rules = contract['complete_contract']
    del rules['tls_and_nonblock_finish_must_be_zero']
    rules.update(tls_finish_must_be_zero=True, nonblock_end_must_equal_full_bridge_result=True,
        nonblock_zero_for_exit_is_protocol_error=True, mismatched_nonzero_nonblock_preserved_full_u64=True,
        admission_order=['shape', 'binding', 'tls', 'bridge_u32_width', 'nonblock_matches_bridge', 'bridge_phase', 'original_providers'])
    for key in ('actual_selected_runtime_root_binding_required', 'original_callback_finish_not_called_earlier'):
        del contract['scope'][key]
    contract['scope']['syscall_return_owner_is_separate_unchanged_v4'] = True
    return source, contract


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    source, contract = compose()
    outputs = {SOURCE: source, ABI: (json.dumps(contract, sort_keys=True, indent=2) + '\n').encode()}
    for path, raw in outputs.items():
        if args.check: assert path.read_bytes() == raw, path
        else:
            assert not path.exists(), path
            path.write_bytes(raw)
    print(json.dumps(dict(status='CHECKED' if args.check else 'AUTHORED',
        files={str(path.relative_to(ROOT)): dict(bytes=len(raw), sha256=sha(raw)) for path, raw in outputs.items()},
        host_subject_calls=0, guest_executions=0), sort_keys=True))


if __name__ == '__main__': main()
