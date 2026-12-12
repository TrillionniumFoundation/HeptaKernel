#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded positional staging/publication from retained HIA owners."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / 'src/x86_vfs_pread_stage.hepta'
COMMIT = ROOT / 'src/x86_vfs_pio_commit.hepta'
READ_STAGE = ROOT / 'src/x86_vfs_read_stage.hepta'
WRITE_COMMIT = ROOT / 'src/x86_vfs_write_commit.hepta'
PREFLIGHT = ROOT / 'src/x86_vfs_pio_preflight.hepta'
OWNER = ROOT / 'src/x86_vfs_exec_pio_syscalls.hepta'
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def replace_once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new, 1)


def source_paths():
    return sorted((Path(__file__).resolve(), STAGE, COMMIT, READ_STAGE,
                   WRITE_COMMIT, PREFLIGHT, OWNER))


def compose():
    stage = READ_STAGE.read_text().replace('vfs_read_stage', 'vfs_pread_stage')
    stage = stage.replace('vfs_read_preflight', 'vfs_pio_preflight')
    stage = replace_once(stage,
        '  branch all_exact admit(request,stage,state) internal()\n',
        '  branch all_exact number(request,stage,state) internal()\n'
        'block number(number_q:readbuf,number_d:mutbuf,number_s:mutbuf)\n'
        '  number_at:usize = const() {"value":0}\n'
        '  number_raw:u64 = call(number_q,number_at) {"function":"read_request_u64"}\n'
        '  number_mask:u64 = const() {"value":4294967295}\n'
        '  number_value:u64 = bit.and(number_raw,number_mask)\n'
        '  number_pread:u64 = const() {"value":17}\n'
        '  number_reading:bool = compare.eq(number_value,number_pread)\n'
        '  branch number_reading admit(number_q,number_d,number_s) unsupported()\n'
        'block unsupported()\n'
        '  unsupported_error:u64 = const() {"value":18446744073709551578}\n'
        '  ret(unsupported_error)\n')
    stage = replace_once(stage,
        '  locate_sixteen:u64 = const() {"value":16}\n',
        '  locate_position_at:usize = const() {"value":64}\n')
    stage = replace_once(stage,
        '  locate_cursor:u64 = call(locate_s,locate_ob,locate_sixteen) {"function":"lc_field"}\n',
        '  locate_cursor:u64 = call(locate_q,locate_position_at) {"function":"read_request_u64"}\n')

    commit = WRITE_COMMIT.read_text().replace('native_vfs_write_commit', 'vfs_pio_commit')
    commit = commit.replace('vfs_write_preflight', 'vfs_pio_preflight')
    commit = commit.replace('vfs_exec_io_syscalls', 'vfs_exec_pio_syscalls')
    commit = commit.replace('wc_fault_hole', 'pc_fault_hole')
    commit = replace_once(commit,
        'fn pc_fault_hole(hole_q:readbuf,hole_s:mutbuf)',
        'fn pc_fault_hole(hole_first_q:readbuf,hole_first_s:mutbuf)')
    commit = replace_once(commit,
        '  normal_write:u64 = const() {"value":1}\n',
        '  normal_mask:u64 = const() {"value":4294967295}\n'
        '  normal_write:u64 = bit.and(normal_number,normal_mask)\n')
    commit = replace_once(commit,
        'block start(hole_q:readbuf,hole_s:mutbuf)\n',
        'block start(hole_first_q:readbuf,hole_first_s:mutbuf)\n'
        '  hole_number_at:usize = const() {"value":0}\n'
        '  hole_number_raw:u64 = call(hole_first_q,hole_number_at) {"function":"read_request_u64"}\n'
        '  hole_number_mask:u64 = const() {"value":4294967295}\n'
        '  hole_number:u64 = bit.and(hole_number_raw,hole_number_mask)\n'
        '  hole_pwrite:u64 = const() {"value":18}\n'
        '  hole_writing:bool = compare.eq(hole_number,hole_pwrite)\n'
        '  branch hole_writing locate(hole_first_q,hole_first_s) done()\n'
        'block locate(hole_q:readbuf,hole_s:mutbuf)\n')
    # The inherited helper used the shared cursor. Positional publication must
    # read R10 even when the OFD cursor/generation has no remaining headroom.
    commit = replace_once(commit,
        '  hole_sixteen:u64 = const() {"value":16}\n',
        '  hole_position_at:usize = const() {"value":64}\n')
    commit = replace_once(commit,
        '  hole_cursor:u64 = call(hole_s,hole_ob,hole_sixteen) {"function":"lc_field"}\n',
        '  hole_cursor:u64 = call(hole_q,hole_position_at) {"function":"read_request_u64"}\n')
    stage, commit = stage.encode(), commit.encode()
    binding = dict(schema='heptakernel.disk-init-pio-providers.v1',
        stage=dict(source=str(STAGE.relative_to(ROOT)), source_sha256=sha(stage),
                   export='vfs_pread_stage', profile='hepta.hia.program.link-views.v1',
                   parameters=['readbuf','mutbuf','mutbuf'], result='u64',
                   effect_mask=14, imports=['vfs_pio_preflight'],
                   readonly_original_request=True, readonly_canonical_state=True,
                   copied_stage_prefix_only=True, accepted_syscall=17),
        commit=dict(source=str(COMMIT.relative_to(ROOT)), source_sha256=sha(commit),
                    export='vfs_pio_commit', profile='hepta.hia.program.subviews.v1',
                    parameters=['mutbuf','mutbuf','mutbuf'], result='u64',
                    effect_mask=14, imports=['vfs_pio_preflight','vfs_exec_pio_syscalls'],
                    accepted_syscalls=[17,18], original_request_fully_restored=True,
                    original_count_admitted_before_prefix=True,
                    oversized_copied_prefix_result=-5, admitted_zero_result=0,
                    positive_admission_zero_prefix_result=-14,
                    zero_prefix_sparse_write_extends_hole=True,
                    zero_prefix_read_preserves_graph=True,
                    private_normalized_offsets=[0,32,40], owner_errno_sign_extended=True),
        originals={str(path.relative_to(ROOT)):sha(path.read_bytes())
                   for path in (READ_STAGE,WRITE_COMMIT,PREFLIGHT,OWNER)},
        root_bytes=[136,4096,9024], explicit_offset_saved_byte=64,
        copied_prefix_byte=128, full_result_bits=64,
        shared_cursor_and_ofd_generation_unchanged=True,
        pwrite_append_uses_inode_size=True, pread_ignores_append=True,
        exclusive_stable_canonical_state_required=True,
        native_fault_recovery=False, runtime_qualified=False,
        full_linux_acceptance='HOLD')
    return stage, commit, binding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    stage, commit, binding = compose()
    if args.check:
        assert STAGE.read_bytes() == stage and COMMIT.read_bytes() == commit
    else:
        STAGE.write_bytes(stage)
        COMMIT.write_bytes(commit)
    print(json.dumps(dict(status='PASS', binding=binding), sort_keys=True))


if __name__ == '__main__':
    main()
