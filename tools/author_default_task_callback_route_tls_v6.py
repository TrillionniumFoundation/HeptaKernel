#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author route-aware COMPLETE from preserved providers and the TLS predicate."""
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
import author_default_task_callback_complete_tls_v5 as prior
import author_disk_init_tls_frame as tls_frame

SOURCE = ROOT / 'src/default_task_callback_route_tls_v6.hepta'
ABI = ROOT / 'compatibility/default-task-callback-route-tls-v6-abi.json'
COMPLETE = 'native_default_task_callback_route_tls_v6'
EXPORTS = (COMPLETE,)
IMPORTS = prior.IMPORTS
MAGIC = int.from_bytes(b'DTCBRC06', 'little')
MASK = (1 << 64) - 1
UNCALLED = -115 & MASK
sha = lambda value: hashlib.sha256(value).hexdigest()
once = prior.once

CAPTURED = b'''fn cb6_captured_is_set(authority:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(authority:mutbuf)
  cb6_at:usize = const() {"value":24}
  cb6_slot:u64 = call(authority,cb6_at) {"function":"cb6_mut_read"}
  cb6_zero:u64 = const() {"value":0}
  cb6_first:bool = compare.eq(cb6_slot,cb6_zero)
  cb6_a:usize = const() {"value":320}
  cb6_b:usize = const() {"value":480}
  cb6_base:usize = select(cb6_first,cb6_a,cb6_b)
  cb6_size:usize = const() {"value":160}
  cb6_frame:readbuf = borrow.read_range(authority,cb6_base,cb6_size)
  cb6_set:bool = call(cb6_frame) {"function":"cb6_is_set"}
  _ = loan.end(cb6_frame)
  ret(cb6_set)
end
'''

ROUTES = b'''block tls(b_tls_r:readbuf,b_tls_a:mutbuf,b_tls_p:mutbuf)
  cb6_tls_at:usize = const() {"value":40}
  cb6_tls:u64 = call(b_tls_r,cb6_tls_at) {"function":"cb5_read"}
  cb6_zero:u64 = const() {"value":0}
  cb6_one:u64 = const() {"value":1}
  cb6_handled:bool = compare.eq(cb6_tls,cb6_zero)
  cb6_delegate:bool = compare.eq(cb6_tls,cb6_one)
  cb6_canonical:bool = bool.or(cb6_handled,cb6_delegate)
  branch cb6_canonical captured_route(b_tls_r,b_tls_a,b_tls_p,cb6_tls) refused(cb6_tls)
block captured_route(cb6_r:readbuf,cb6_a:mutbuf,cb6_p:mutbuf,cb6_status:u64)
  cb6_set:bool = call(cb6_a) {"function":"cb6_captured_is_set"}
  branch cb6_set handled_route(cb6_r,cb6_a,cb6_status) delegated_route(cb6_r,cb6_a,cb6_p,cb6_status)
block delegated_route(cb6_r:readbuf,cb6_a:mutbuf,cb6_p:mutbuf,cb6_status:u64)
  cb6_at:usize = const() {"value":56}
  cb6_tag:u64 = call(cb6_r,cb6_at) {"function":"cb5_read"}
  cb6_one:u64 = const() {"value":1}
  cb6_route_ok:bool = compare.eq(cb6_tag,cb6_one)
  cb6_status_ok:bool = compare.eq(cb6_status,cb6_one)
  cb6_ok:bool = bool.and(cb6_route_ok,cb6_status_ok)
  branch cb6_ok bridge_width(cb6_r,cb6_a,cb6_p) protocol()
block handled_route(cb6_r:readbuf,cb6_a:mutbuf,cb6_status:u64)
  cb6_at:usize = const() {"value":56}
  cb6_tag:u64 = call(cb6_r,cb6_at) {"function":"cb5_read"}
  cb6_phase:u64 = call(cb6_a,cb6_at) {"function":"cb5_mut_read"}
  cb6_two:u64 = const() {"value":2}
  cb6_zero:u64 = const() {"value":0}
  cb6_eight:u64 = const() {"value":8}
  cb6_route_ok:bool = compare.eq(cb6_tag,cb6_two)
  cb6_status_ok:bool = compare.eq(cb6_status,cb6_zero)
  cb6_phase_ok:bool = compare.eq(cb6_phase,cb6_eight)
  cb6_first:bool = bool.and(cb6_route_ok,cb6_status_ok)
  cb6_ok:bool = bool.and(cb6_first,cb6_phase_ok)
  branch cb6_ok uncalled_bridge(cb6_r,cb6_a) protocol()
block uncalled_bridge(cb6_r:readbuf,cb6_a:mutbuf)
  cb6_bridge_at:usize = const() {"value":32}
  cb6_end_at:usize = const() {"value":48}
  cb6_bridge:u64 = call(cb6_r,cb6_bridge_at) {"function":"cb5_read"}
  cb6_end:u64 = call(cb6_r,cb6_end_at) {"function":"cb5_read"}
  cb6_uncalled:u64 = const() {"value":18446744073709551501}
  cb6_bridge_ok:bool = compare.eq(cb6_bridge,cb6_uncalled)
  cb6_end_ok:bool = compare.eq(cb6_end,cb6_uncalled)
  cb6_ok:bool = bool.and(cb6_bridge_ok,cb6_end_ok)
  branch cb6_ok legacy(cb6_r,cb6_a) protocol()
'''


def unique_route_values(template):
    """The compiler requires each SSA spelling to be unique in the function."""
    result = []
    blocks = re.split(rb'(?=^block )', template, flags=re.M)
    assert blocks[0] == b''
    for index, block in enumerate(blocks[1:]):
        parameters = block.split(b'\n', 1)[0].split(b'(', 1)[1].split(b')', 1)[0]
        names = {item.split(b':', 1)[0] for item in parameters.split(b',') if item}
        names.update(re.findall(rb'^  ([A-Za-z_][A-Za-z_0-9]*):', block, re.M))
        mapping = {name: b'route' + str(index).encode() + b'_' + name for name in names}
        result.append(re.sub(rb'\b[A-Za-z_][A-Za-z_0-9]*\b',
            lambda match: mapping.get(match.group(), match.group()), block))
    return b''.join(result)


def compose():
    old_source, old_contract = prior.compose()
    assert prior.SOURCE.read_bytes() == old_source
    assert prior.ABI.read_bytes() == (json.dumps(old_contract, sort_keys=True, indent=2) + '\n').encode()
    admit, coordinator, tls_contract = tls_frame.compose()
    assert tls_frame.ADMIT.read_bytes() == admit and tls_frame.SOURCE.read_bytes() == coordinator
    assert tls_frame.ABI.read_bytes() == (json.dumps(tls_contract, sort_keys=True, indent=2) + '\n').encode()
    functions = prior.prior.authority.prior.functions
    old = functions(old_source)
    complete = once(old[prior.COMPLETE], ('fn ' + prior.COMPLETE + '(').encode(), ('fn ' + COMPLETE + '(').encode())
    complete = once(complete, ('tls_v40:u64 = const() {"value":' + str(prior.MAGIC) + '}').encode(),
                    ('tls_v40:u64 = const() {"value":' + str(MAGIC) + '}').encode())
    complete = once(complete, b'tls_v44:u64 = const() {"value":5}', b'tls_v44:u64 = const() {"value":6}')
    removed_reserved = b'''  tls_v56:usize = const() {"value":56}
  tls_v57:u64 = call(b_binding_r,tls_v56) {"function":"cb5_read"}
  tls_v58:u64 = const() {"value":0}
  tls_v59:bool = compare.eq(tls_v57,tls_v58)
'''
    complete = once(complete, removed_reserved, b'')
    complete = once(complete, b'''  tls_v70:bool = bool.and(tls_v69,tls_v59)
  tls_v71:bool = bool.and(tls_v70,tls_v64)
''', b'  tls_v71:bool = bool.and(tls_v69,tls_v64)\n')
    first, last = complete.index(b'block tls('), complete.index(b'block bridge_width(')
    removed_tls = complete[first:last]
    assert removed_tls.count(b'block ') == 1
    rendered_routes = unique_route_values(ROUTES)
    complete = complete[:first] + rendered_routes + complete[last:]
    selected = ('cb5_read', 'cb5_mut_read', 'cb5_exit_frame_equal')
    mapping = {name: name.replace('cb5_', 'cb6_') for name in selected}
    bodies = b''.join(old[name] for name in selected) + complete
    renamed = re.sub(rb'\bcb5_(?:read|mut_read|exit_frame_equal)\b',
        lambda match: mapping[match.group().decode()].encode(), bodies)
    original_predicate = functions(admit)['tf_is_set']
    predicate = original_predicate.replace(b'fn tf_is_set(', b'fn cb6_is_set(').replace(
        b'{"function":"tf_read"}', b'{"function":"cb6_read"}')
    assert predicate.replace(b'fn cb6_is_set(', b'fn tf_is_set(').replace(
        b'{"function":"cb6_read"}', b'{"function":"tf_read"}') == original_predicate
    header = 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(' + COMPLETE + ')\n'
    header += ''.join('import ' + name + '(' + args + ') -> (u64) effects(' + effects + ')\n'
                      for name, args, effects in IMPORTS)
    source = header.encode() + predicate + CAPTURED + renamed
    assert len(functions(source)) == 6
    assert not any(token in source for token in (b'x86.', b'buffer.address', b'borrow.address', b'mmio.', b'atomic.'))
    contract = copy.deepcopy(old_contract)
    contract.update(schema='heptakernel.default-task-callback-route-tls-v6-abi.v1', version=6,
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source),
        exports=[dict(name=COMPLETE, parameters=[6, 7, 7], root_bytes=[256, 1408, 4096], result=1, effects=14)],
        preserved_v5=dict(source=str(prior.SOURCE.relative_to(ROOT)), source_sha256=sha(old_source),
            abi_sha256=sha(prior.ABI.read_bytes()), original_complete_unchanged=prior.COMPLETE),
        original_tls_frame=dict(source=str(tls_frame.SOURCE.relative_to(ROOT)), source_sha256=sha(coordinator),
            admission_source=str(tls_frame.ADMIT.relative_to(ROOT)), admission_source_sha256=sha(admit),
            abi=str(tls_frame.ABI.relative_to(ROOT)), abi_sha256=sha(tls_frame.ABI.read_bytes()),
            frame_export=tls_frame.EXPORT, ordinary_prepare=tls_frame.PREPARE,
            actual_frame_handled_status=0, actual_frame_delegation_status=1,
            original_set_predicate_sha256=sha(original_predicate)),
        derivation=dict(unchanged_helpers=list(selected), helper_renames=mapping,
            old_complete_sha256=sha(old[prior.COMPLETE]),
            removed_reserved_binding_sha256=sha(removed_reserved), removed_tls_block_sha256=sha(removed_tls),
            new_route_blocks_sha256=sha(rendered_routes), captured_selector_sha256=sha(CAPTURED),
            original_predicate_definition_and_read_helper_renames_only=True,
            original_provider_calls_unchanged=[name for name, _, _ in IMPORTS]))
    contract['receipt'].update(magic=MAGIC, version=6)
    fields = contract['receipt']['fields']
    del fields['reserved_zero']
    fields['route'] = 56
    contract['receipt']['routes'] = dict(bridge=1, handled_tls=2)
    contract['receipt']['uncalled_bridge_and_nonblock'] = UNCALLED
    rules = contract['complete_contract']
    del rules['tls_finish_must_be_zero']
    rules.update(tls_canonical_statuses=[0, 1], other_tls_status_preserved_full_u64=True,
        route_mismatch_protocol_error=-71, handled_tls_requires_phase=8,
        handled_tls_calls_bridge=False, handled_tls_calls_nonblock=False,
        handled_tls_legacy_finish_successful_handler_status=0,
        bridge_route_requires_actual_tls_delegation=1,
        captured_route_predicate=dict(authority_slot_offset=24, raw_bases=[320, 480],
            nr_offset=112, nr_low32=158, rdi_offset=72, rdi_low32_values=[4097, 4098],
            post_tls_receipt_raw_used_for_classification=False),
        admission_order=['shape', 'binding', 'tls_full_width_status', 'captured_predicate_and_route',
            'handled_uncalled_sentinels_or_bridge_u32_width', 'bridge_nonblock_matches_bridge',
            'bridge_phase', 'original_providers'])
    bridge = contract['required_bridge']
    del bridge['full_bridge_and_original_fd_cleanup_must_execute_before_receipt']
    del bridge['original_tls_completion_and_nonblock_end_precede_this_owner']
    bridge.update(applies_to_route=1, actual_tls_frame_precedes_bridge=True,
        tls_delegation_leaves_raw_frame_unchanged=True,
        full_bridge_and_original_fd_cleanup_must_execute_before_bridge_receipt=True,
        original_nonblock_end_precedes_bridge_receipt=True,
        handled_tls_route_must_skip_bridge_and_nonblock=True)
    contract['scope'].update(actual_tls_result_origin_requires_fixed_wrapper=True,
        ordinary_prepare_boundary_does_not_execute_privileged_tls=True,
        wrong_route_refusal_requires_fail_stop_without_retry_or_reuse=True)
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
