#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the production split copy window before any prepared heap PTE store."""
from __future__ import annotations
import argparse,copy,hashlib,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_brk_publish as retained

SOURCE=ROOT/'src/disk_init_prepared_brk_publish_v1.hepta'
ABI=ROOT/'compatibility/disk-init-prepared-brk-publish-v1-abi.json'
BASE=ROOT/'src/disk_init_brk_publish.hepta'
BASE_ABI=ROOT/'compatibility/disk-init-brk-publish-abi.json'
BASE_SHA='b49b0163655f3036fc56918a4242af0a93dedef3b537311af331974d3c88d0d2'
BASE_ABI_SHA='8b816693a8ff1af5900d90344961abb6769c12d827143c215c9728da6f512926'
HEADER=retained.HEADER
LEGACY,SHADOW,SHARED=retained.LEGACY,retained.SHADOW,retained.SHARED
sha=lambda raw:hashlib.sha256(raw).hexdigest()
function=retained.function

IDENTITY=r'''fn bp_identity(request:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(request:u64)
  pi_root_at:u64 = const() {"value":24}
  pi_root:u64 = call(request,pi_root_at) {"function":"av_load64"}
  pi_pd_at:u64 = const() {"value":40}
  pi_pd:u64 = call(request,pi_pd_at) {"function":"av_load64"}
  pi_first:u64 = const() {"value":0}
  jump loop(request,pi_root,pi_pd,pi_first)
block loop(pi_loop_request:u64,pi_loop_root:u64,pi_loop_pd:u64,pi_loop_index:u64)
  pi_count:u64 = const() {"value":512}
  pi_more:bool = compare.lt(pi_loop_index,pi_count)
  branch pi_more entry(pi_loop_request,pi_loop_root,pi_loop_pd,pi_loop_index) copy(pi_loop_request)
block entry(pi_entry_request:u64,pi_entry_root:u64,pi_entry_pd:u64,pi_entry_index:u64)
  pi_eight:u64 = const() {"value":8}
  pi_at:u64 = int.mul.wrap(pi_entry_index,pi_eight)
  pi_actual:u64 = call(pi_entry_pd,pi_at) {"function":"av_load64"}
  pi_copy_index:u64 = const() {"value":3}
  pi_is_copy:bool = compare.eq(pi_entry_index,pi_copy_index)
  pi_copy_offset:u64 = const() {"value":12288}
  pi_copy_table:u64 = int.add.wrap(pi_entry_root,pi_copy_offset)
  pi_nonleaf_flags:u64 = const() {"value":7}
  pi_copy_entry:u64 = bit.or(pi_copy_table,pi_nonleaf_flags)
  pi_huge_bytes:u64 = const() {"value":2097152}
  pi_huge_base:u64 = int.mul.wrap(pi_entry_index,pi_huge_bytes)
  pi_huge_flags:u64 = const() {"value":131}
  pi_huge_entry:u64 = bit.or(pi_huge_base,pi_huge_flags)
  pi_expected:u64 = select(pi_is_copy,pi_copy_entry,pi_huge_entry)
  pi_nonleaf_mask:u64 = const() {"value":18446744073709551583}
  pi_leaf_mask:u64 = const() {"value":18446744073709551519}
  pi_mask:u64 = select(pi_is_copy,pi_nonleaf_mask,pi_leaf_mask)
  pi_observed:u64 = bit.and(pi_actual,pi_mask)
  pi_matches:bool = compare.eq(pi_observed,pi_expected)
  pi_one:u64 = const() {"value":1}
  pi_next:u64 = int.add.wrap(pi_entry_index,pi_one)
  branch pi_matches loop(pi_entry_request,pi_entry_root,pi_entry_pd,pi_next) no()
block copy(pi_copy_request:u64)
  pi_copied:bool = call(pi_copy_request) {"function":"bp_copy_window"}
  ret(pi_copied)
block no()
  pi_false:bool = const() {"value":false}
  ret(pi_false)
end
'''

COPY=r'''fn bp_copy_window(request:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(request:u64)
  pc_context_at:u64 = const() {"value":120}
  pc_context:u64 = call(request,pc_context_at) {"function":"av_load64"}
  pc_root_at:u64 = const() {"value":24}
  pc_root:u64 = call(request,pc_root_at) {"function":"av_load64"}
  pc_start_at:u64 = const() {"value":72}
  pc_start:u64 = call(request,pc_start_at) {"function":"av_load64"}
  pc_end_at:u64 = const() {"value":80}
  pc_end:u64 = call(request,pc_end_at) {"function":"av_load64"}
  pc_copy_at:u64 = const() {"value":53304}
  pc_copy:u64 = call(pc_context,pc_copy_at) {"function":"av_load64"}
  pc_pair_bytes:u64 = const() {"value":8192}
  pc_page_mask:u64 = const() {"value":4095}
  pc_numeric:bool = call(pc_copy,pc_pair_bytes,pc_page_mask) {"function":"av_numeric"}
  pc_extent:bool = call(pc_start,pc_end,pc_copy,pc_pair_bytes) {"function":"av_extent"}
  pc_root_bytes:u64 = const() {"value":24576}
  pc_root_disjoint:bool = call(pc_copy,pc_pair_bytes,pc_root,pc_root_bytes) {"function":"av_disjoint"}
  pc_context_bytes:u64 = const() {"value":65600}
  pc_context_disjoint:bool = call(pc_copy,pc_pair_bytes,pc_context,pc_context_bytes) {"function":"av_disjoint"}
  pc_geometry_left:bool = bool.and(pc_numeric,pc_extent)
  pc_geometry_right:bool = bool.and(pc_root_disjoint,pc_context_disjoint)
  pc_geometry:bool = bool.and(pc_geometry_left,pc_geometry_right)
  pc_first:u64 = const() {"value":0}
  branch pc_geometry header(pc_context,pc_root,pc_start,pc_end,pc_copy,pc_first) no()
block header(pc_h_context:u64,pc_h_root:u64,pc_h_start:u64,pc_h_end:u64,pc_h_copy:u64,pc_h_index:u64)
  pc_header_words:u64 = const() {"value":7}
  pc_header_more:bool = compare.lt(pc_h_index,pc_header_words)
  pc_header_zero:u64 = const() {"value":0}
  branch pc_header_more word(pc_h_context,pc_h_root,pc_h_start,pc_h_end,pc_h_copy,pc_h_index) table(pc_h_root,pc_h_copy,pc_header_zero)
block word(pc_w_context:u64,pc_w_root:u64,pc_w_start:u64,pc_w_end:u64,pc_w_copy:u64,pc_w_index:u64)
  pc_word_bytes:u64 = const() {"value":8}
  pc_word_offset:u64 = int.mul.wrap(pc_w_index,pc_word_bytes)
  pc_header_at:u64 = const() {"value":53248}
  pc_word_at:u64 = int.add.wrap(pc_header_at,pc_word_offset)
  pc_word_seen:u64 = call(pc_w_context,pc_word_at) {"function":"av_load64"}
  pc_zero:u64 = const() {"value":0}
  pc_one:u64 = const() {"value":1}
  pc_two:u64 = const() {"value":2}
  pc_three:u64 = const() {"value":3}
  pc_is_magic:bool = compare.eq(pc_w_index,pc_zero)
  pc_is_start:bool = compare.eq(pc_w_index,pc_one)
  pc_is_end:bool = compare.eq(pc_w_index,pc_two)
  pc_is_root:bool = compare.eq(pc_w_index,pc_three)
  pc_want_root:u64 = select(pc_is_root,pc_w_root,pc_zero)
  pc_want_end:u64 = select(pc_is_end,pc_w_end,pc_want_root)
  pc_want_start:u64 = select(pc_is_start,pc_w_start,pc_want_end)
  pc_word_want:u64 = select(pc_is_magic,pc_three,pc_want_start)
  pc_word_matches:bool = compare.eq(pc_word_seen,pc_word_want)
  pc_word_next:u64 = int.add.wrap(pc_w_index,pc_one)
  branch pc_word_matches header(pc_w_context,pc_w_root,pc_w_start,pc_w_end,pc_w_copy,pc_word_next) no()
block table(pc_t_root:u64,pc_t_copy:u64,pc_t_index:u64)
  pc_table_words:u64 = const() {"value":512}
  pc_table_more:bool = compare.lt(pc_t_index,pc_table_words)
  branch pc_table_more leaf(pc_t_root,pc_t_copy,pc_t_index) yes()
block leaf(pc_l_root:u64,pc_l_copy:u64,pc_l_index:u64)
  pc_copy_offset:u64 = const() {"value":12288}
  pc_copy_table:u64 = int.add.wrap(pc_l_root,pc_copy_offset)
  pc_leaf_bytes:u64 = const() {"value":8}
  pc_leaf_offset:u64 = int.mul.wrap(pc_l_index,pc_leaf_bytes)
  pc_leaf_seen:u64 = call(pc_copy_table,pc_leaf_offset) {"function":"av_load64"}
  pc_l_zero:u64 = const() {"value":0}
  pc_l_one:u64 = const() {"value":1}
  pc_l_last:u64 = const() {"value":511}
  pc_leaf_first:bool = compare.eq(pc_l_index,pc_l_zero)
  pc_leaf_second:bool = compare.eq(pc_l_index,pc_l_one)
  pc_leaf_snapshot:bool = compare.eq(pc_l_index,pc_l_last)
  pc_page:u64 = const() {"value":4096}
  pc_next_copy:u64 = int.add.wrap(pc_l_copy,pc_page)
  pc_user_flags:u64 = const() {"value":9223372036854775815}
  pc_first_entry:u64 = bit.or(pc_l_copy,pc_user_flags)
  pc_second_entry:u64 = bit.or(pc_next_copy,pc_user_flags)
  pc_snapshot_entry:u64 = const() {"value":9223372036863160323}
  pc_want_snapshot:u64 = select(pc_leaf_snapshot,pc_snapshot_entry,pc_l_zero)
  pc_want_second:u64 = select(pc_leaf_second,pc_second_entry,pc_want_snapshot)
  pc_leaf_want:u64 = select(pc_leaf_first,pc_first_entry,pc_want_second)
  pc_absent:bool = compare.eq(pc_leaf_want,pc_l_zero)
  pc_all_bits:u64 = const() {"value":18446744073709551615}
  pc_ad_mask:u64 = const() {"value":18446744073709551519}
  pc_leaf_mask:u64 = select(pc_absent,pc_all_bits,pc_ad_mask)
  pc_leaf_observed:u64 = bit.and(pc_leaf_seen,pc_leaf_mask)
  pc_leaf_matches:bool = compare.eq(pc_leaf_observed,pc_leaf_want)
  pc_leaf_next:u64 = int.add.wrap(pc_l_index,pc_l_one)
  branch pc_leaf_matches table(pc_l_root,pc_l_copy,pc_leaf_next) no()
block yes()
  pc_true:bool = const() {"value":true}
  ret(pc_true)
block no()
  pc_false:bool = const() {"value":false}
  ret(pc_false)
end
'''

def compose():
    raw,abi=BASE.read_bytes(),BASE_ABI.read_bytes()
    assert sha(raw)==BASE_SHA and sha(abi)==BASE_ABI_SHA
    assert retained.compose()==(raw,abi)
    old=function(raw,'bp_identity')
    replacement=(IDENTITY+COPY).encode()
    assert raw.count(old)==1 and b'fn bp_copy_window(' not in raw
    result=raw.replace(old,replacement)
    assert result.replace(replacement,old)==raw
    original={m[1]:m[0] for m in re.finditer(rb'^fn (\w+)\([\s\S]*?^end\n',raw,re.M)}
    current={m[1]:m[0] for m in re.finditer(rb'^fn (\w+)\([\s\S]*?^end\n',result,re.M)}
    assert set(current)==set(original)|{b'bp_copy_window'}
    assert all(current[n]==body for n,body in original.items() if n!=b'bp_identity')
    contract=copy.deepcopy(json.loads(abi))
    contract.update(schema='heptakernel.disk-init-prepared-brk-publish-v1.abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(result),
        predecessor=dict(source=str(BASE.relative_to(ROOT)),source_sha256=BASE_SHA,
          abi=str(BASE_ABI.relative_to(ROOT)),abi_sha256=BASE_ABI_SHA,
          complete_inverse=True,unchanged_functions=sorted(n.decode() for n in original if n!=b'bp_identity')),
        production_copy_window=dict(kernel_pd_index=3,copy_pt_offset=12288,
          huge_identity_entries=511,nonleaf_expected_flags=7,nonleaf_allowed_hardware_bits=32,
          present_leaf_allowed_hardware_bits=96,absent_bits_exact=True,
          complete_copy_table_entries=512,copy_header_context_offset=53248,
          copy_pair_header_offset=56,retired_loader_slots=[16,17,18,19,20],
          request_copy_pair_in_kernel_extent=True,copy_pair_disjoint_from_roots_and_context=True))
    contract['heap_mode']['kernel_identity_huge_pages_checked']=511
    encoded=(json.dumps(contract,sort_keys=True,indent=2)+'\n').encode()
    return result,encoded

def check():
    raw,abi=compose()
    assert SOURCE.read_bytes()==raw and ABI.read_bytes()==abi
    return dict(schema='heptakernel.prepared-brk-publish-source.v1',status='SOURCE_BOUND',
        source_sha256=sha(raw),abi_sha256=sha(abi),contract=json.loads(abi),
        complete_predecessor_inverse=True,original_source_unchanged=True,
        source_and_abi_reproduced=True,native_execution_qualified=False,
        subject_native_calls=0,privileged_executions=0,guest_executions=0)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--write',action='store_true');a=p.parse_args()
    if a.write:
        raw,abi=compose();SOURCE.write_bytes(raw);ABI.write_bytes(abi)
    print(json.dumps(check(),sort_keys=True))
if __name__=='__main__':main()
