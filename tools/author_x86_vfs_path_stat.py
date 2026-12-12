#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author ordinary stat/lstat over the two-row resident file namespace.

Python composes HIA text and its source contract. The existing native views
compiler emits all machine code; no descriptor is opened or released.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Path-stat source authoring requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_path_stat.hepta'
ABI = ROOT / 'compatibility/native-vfs-path-stat-abi.json'
FSTAT = ROOT / 'src/x86_vfs_fstat.hepta'
OPEN = ROOT / 'src/x86_vfs_open_syscalls.hepta'
EXPORT = 'native_vfs_path_stat'
PROFILE = 'hepta.hia.program.link-views.v1'
ORIGINAL_SHA256 = {
    'fstat': '35928d4a517706f792e01509f968140a75e22c083f2e431838475e35b7aaaff8',
    'open': 'fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635',
}
PATH_FUNCTIONS = ('op_capture_name', 'op_resolve', 'op_ns_u64', 'op_ns_byte',
                  'op_read_request_u64', 'op_directory_valid', 'op_component_supported')
sha = lambda data: hashlib.sha256(data).hexdigest()


def functions(source):
    rows = re.findall(rb'^(fn ([A-Za-z_0-9]+)\(.*?^end\n)', source, re.M | re.S)
    result = {name.decode(): body for body, name in rows}
    assert len(result) == len(rows)
    return result


def rename(body, names):
    result = body
    for old, new in sorted(names.items(), key=lambda row: len(row[0]), reverse=True):
        result = result.replace(('fn ' + old + '(').encode(), ('fn ' + new + '(').encode())
        result = result.replace(('"function":"' + old + '"').encode(),
                                ('"function":"' + new + '"').encode())
    return result


ENTRY = b'''fn native_vfs_path_stat(q:readbuf,user:mutbuf,state:readbuf) -> (u64) effects(read,write,trap) entry(start)
block start(q:readbuf,user:mutbuf,state:readbuf)
  qn:usize = buffer.len(q)
  un:usize = buffer.len(user)
  sn:usize = buffer.len(state)
  qw:usize = const() {"value":224}
  uw:usize = const() {"value":4096}
  sw:usize = const() {"value":9024}
  qgood:bool = compare.eq(qn,qw)
  ugood:bool = compare.eq(un,uw)
  sgood:bool = compare.eq(sn,sw)
  qugood:bool = bool.and(qgood,ugood)
  good:bool = bool.and(qugood,sgood)
  branch good number(q,user,state) invalid()
block number(nq:readbuf,nu:mutbuf,ns:readbuf)
  nzero:u64 = const() {"value":0}
  nraw:u64 = call(nq,nzero) {"function":"pst_request_at"}
  nmask:u64 = const() {"value":4294967295}
  nr:u64 = bit.and(nraw,nmask)
  stat:u64 = const() {"value":4}
  lstat:u64 = const() {"value":6}
  is_stat:bool = compare.eq(nr,stat)
  is_lstat:bool = compare.eq(nr,lstat)
  supported:bool = bool.or(is_stat,is_lstat)
  branch supported capture(nq,nu,ns) unknown()
block capture(cq:readbuf,cu:mutbuf,cs:readbuf)
  name:u64 = call(cq,cu) {"function":"pst_path_capture_name"}
  graph_valid:bool = call(cs) {"function":"pst_state_valid"}
  branch graph_valid captured(cq,cu,cs,name) internal()
block captured(rq:readbuf,ru:mutbuf,rs:readbuf,rname:u64)
  high:u64 = const() {"value":9223372036854775808}
  name_error:bool = compare.ge(rname,high)
  branch name_error error(rname) directory(rq,ru,rs,rname)
block directory(dq:readbuf,du:mutbuf,ds:readbuf,dname:u64)
  directory_valid:bool = call(dq) {"function":"pst_path_directory_valid"}
  branch directory_valid resolve(dq,du,ds,dname) internal()
block resolve(lq:readbuf,lu:mutbuf,ls:readbuf,lname:u64)
  inode:u64 = call(lq,lu,lname) {"function":"pst_path_resolve"}
  inode_high:u64 = const() {"value":9223372036854775808}
  inode_error:bool = compare.ge(inode,inode_high)
  branch inode_error error(inode) pin(lq,lu,ls,inode)
block pin(pq:readbuf,pu:mutbuf,ps:readbuf,pinode:u64)
  pin_valid:bool = call(ps) {"function":"pst_exec_pin_valid"}
  branch pin_valid writers(pq,pu,ps,pinode) internal()
block writers(wq:readbuf,wu:mutbuf,ws:readbuf,winode:u64)
  active_at:u64 = const() {"value":9008}
  active_inode:u64 = call(ws,active_at) {"function":"pst_state_at"}
  active_writer:bool = call(ws,active_inode) {"function":"pst_exec_writable"}
  branch active_writer internal() address(wq,wu,ws,winode)
block address(aq:readbuf,au:mutbuf,as:readbuf,ainode:u64)
  output_at:u64 = const() {"value":32}
  output:u64 = call(aq,output_at) {"function":"pst_request_at"}
  base:u64 = const() {"value":6291456}
  last:u64 = const() {"value":6295408}
  above:bool = compare.ge(output,base)
  below:bool = compare.le(output,last)
  output_valid:bool = bool.and(above,below)
  branch output_valid metadata(au,as,ainode,output,base) fault()
block metadata(mu:mutbuf,ms:readbuf,minode:u64,moutput:u64,mbase:u64)
  inode_base:u64 = call(minode) {"function":"pst_inode_base"}
  size_at:u64 = const() {"value":8}
  size:u64 = call(ms,inode_base,size_at) {"function":"pst_field"}
  offset:u64 = int.sub.wrap(moutput,mbase)
  result:u64 = call(mu,offset,minode,size) {"function":"pst_emit"}
  ret(result)
block error(value:u64)
  ret(value)
block invalid()
  invalid_value:u64 = const() {"value":18446744073709551594}
  ret(invalid_value)
block internal()
  internal_value:u64 = const() {"value":18446744073709551611}
  ret(internal_value)
block unknown()
  unknown_value:u64 = const() {"value":18446744073709551578}
  ret(unknown_value)
block fault()
  fault_value:u64 = const() {"value":18446744073709551602}
  ret(fault_value)
end
'''

LOOKUP_READER = b'''fn pst_path_request_at(q:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)
block start(q:readbuf,at:u64)
  legacy_path:u64 = const() {"value":32}
  is_path:bool = compare.eq(at,legacy_path)
  branch is_path pathname(q) directory(at)
block pathname(path_q:readbuf)
  actual_path:u64 = const() {"value":24}
  pointer:u64 = call(path_q,actual_path) {"function":"pst_request_at"}
  ret(pointer)
block directory(directory_at:u64)
  legacy_dirfd:u64 = const() {"value":24}
  is_dirfd:bool = compare.eq(directory_at,legacy_dirfd)
  branch is_dirfd cwd() unused()
block cwd()
  at_fdcwd:u64 = const() {"value":4294967196}
  ret(at_fdcwd)
block unused()
  zero:u64 = const() {"value":0}
  ret(zero)
end
'''

EMIT_PREFIX = b'''fn pst_emit(user:mutbuf,offset:u64,inode:u64,size:u64) -> (u64) effects(read,write,trap) entry(start)
block start(user:mutbuf,offset:u64,inode:u64,size:u64)
  first:u64 = const() {"value":0}
  jump clear(user,offset,inode,size,first)
'''


def compose():
    fstat, opened = FSTAT.read_bytes(), OPEN.read_bytes()
    assert sha(fstat) == ORIGINAL_SHA256['fstat']
    assert sha(opened) == ORIGINAL_SHA256['open']
    ff, of = functions(fstat), functions(opened)
    fnames = {name: 'pst_' + name[len('fstat_'):] for name in ff if name.startswith('fstat_')}
    onames = {name: 'pst_path_' + name[len('op_'):] for name in PATH_FUNCTIONS}
    onames['op_request_at'] = 'pst_path_request_at'
    retained, records = [], {}
    for label, path, available, selected, names in [
            ('fstat',FSTAT,ff,tuple(fnames),fnames),
            ('pathname',OPEN,of,PATH_FUNCTIONS,onames)]:
        rows = {}
        for old in selected:
            body = available[old]
            adapted = rename(body,names)
            assert rename(adapted,{new:prior for prior,new in names.items()}) == body
            retained.append(adapted)
            rows[old] = dict(private_name=names[old],original_bytes=len(body),
                original_sha256=sha(body),adapted_bytes=len(adapted),adapted_sha256=sha(adapted))
        records[label] = dict(source=str(path.relative_to(ROOT)),source_sha256=sha(path.read_bytes()),
            function_renames=names,functions=rows,inverse_renames_restore_exact_bodies=True,
            predicates_control_flow_constants_and_view_types_unchanged=True)
    parent = ff['native_vfs_fstat']
    first, last = parent.index(b'block clear('), parent.index(b'block badfd()')
    original_blocks = parent[first:last]
    assert re.findall(rb'^block ([^(]+)\(',original_blocks,re.M) == [b'clear',b'clear_byte',b'publish']
    adapted_blocks = rename(original_blocks,fnames)
    assert rename(adapted_blocks,{new:old for old,new in fnames.items()}) == original_blocks
    emit = EMIT_PREFIX + adapted_blocks + b'end\n'
    prefix = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n').encode()
    source = prefix + ENTRY + LOOKUP_READER + emit + b''.join(retained)
    all_functions = functions(source)
    assert len(all_functions) == 24
    assert not any(token in source for token in (b'import ',b'x86.',b'privilege',b'atomic',b'borrow.'))
    assert source.count(b'buffer.store(') == 2
    contract = dict(
        schema='heptakernel.native-vfs-path-stat-abi.v1',source=str(SOURCE.relative_to(ROOT)),
        source_sha256=sha(source),profile=PROFILE,export=EXPORT,
        arguments=['q:readbuf','user:mutbuf','state:readbuf'],root_bytes=[224,4096,9024],
        result='u64',effects=['read','write','trap'],effect_mask=14,scalar_register_words=6,
        syscalls=[4,6],syscall_number_low32=True,unsupported_syscalls_include=[5,262,332],
        saved_register_bytes=128,register_offsets=dict(number=0,pathname=24,output=32),
        pathname_and_output_full_width=True,unrelated_registers_ignored=True,
        q=dict(bytes=224,saved=[0,128],namespace=[128,96],readonly=True),
        namespace=dict(bytes=96,rows=2,row_bytes=48,fields=['inode','length','name[32]'],
            inode_ids=[1,2],name_minimum=1,name_maximum=31,nonzero_non_slash_name_bytes=True,
            complete_name_padding_zero=True,unique_names=True,inode_aliases_and_swaps_allowed=True,
            dynamic_names=True,complete_namespace_checked_before_lookup=True),
        pathname=dict(virtual_window=[0x600000,0x601000],maximum_scan_bytes=64,
            successful_name_bytes=[1,63],one_optional_leading_slash=True,
            relative_dirfd_is_implicit_at_fdcwd=True,implicit_dirfd_low32=0xffffff9c,
            additional_slashes_or_dot_or_dotdot_or_root_only_result=-95,
            empty_result=-2,missing_result=-2,unterminated_64_result=-36,
            page_end_before_64_and_before_nul_result=-14,full_width_pointer_required=True,
            scan_limit_checked_before_next_page_boundary=True),
        output=dict(bytes=144,virtual_base=0x600000,last_valid_address=0x600f70,
            success_changes_exact_interval=True,pathname_overlap_allowed=True,
            all_path_and_metadata_reads_finish_before_first_store=True,
            rejection_preserves_entire_user_view=True),
        state=dict(bytes=9024,canonical_bytes=8992,pin=[8992,32],readonly=True,
            complete_graph_validation=True,execution_pin_validation=True,
            active_executable_writer_is_invalid_state=True,
            descriptor_availability_not_required=True,free_descriptor_search=False,
            descriptor_or_ofd_generations_not_reserved=True,open_close_operations=0,
            fd_ofd_reference_cursor_and_generation_changes=0),
        metadata=dict(device=1,inode_ids=[1,2],nlink=1,mode=0o100600,uid=0,gid=0,
            rdev=0,size='current canonical inode size 0..4096',blksize=4096,blocks=8,
            timestamps_and_padding_and_reserved_zero=True,
            block_count_independent_of_logical_size=True,nlink_does_not_count_dynamic_namespace_aliases=True,
            fields=[dict(offset=offset,bytes=width,name=name) for offset,width,name in
                [(0,8,'st_dev'),(8,8,'st_ino'),(16,8,'st_nlink'),(24,4,'st_mode'),
                 (28,4,'st_uid'),(32,4,'st_gid'),(36,4,'padding'),(40,8,'st_rdev'),
                 (48,8,'st_size'),(56,8,'st_blksize'),(64,8,'st_blocks'),
                 (72,48,'timestamp_pairs'),(120,24,'reserved')]]),
        statuses=dict(success=0,wrong_root_extent=-22,unsupported_syscall=-38,
            invalid_graph_namespace_pin_or_writer=-5,pathname_or_output_range_fault=-14,
            missing_or_empty_path=-2,unterminated_bounded_name=-36,unsupported_component=-95),
        precedence=['exact root extents','low32 syscall number',
            'capture bounded name while retaining possible error','whole canonical graph',
            'consume captured pathname error','complete dynamic namespace','component and inode lookup',
            'execution pin','absence of active executable writer','complete output interval',
            'read current inode size then publish exact stat bytes'],
        refusal_preserves_all_roots=True,success_preserves_request_and_complete_state=True,
        private_path_reader=dict(old_path_selector=32,actual_saved_path_offset=24,
            old_dirfd_selector=24,implicit_dirfd=0xffffff9c,
            old_capture_and_lookup_function_bodies_otherwise_unchanged=True),
        source_lineage=dict(published_parent_commit='c2f14054e9c509d112b9eead54bc3edfa5c4b50b',
            retained=records,
            stat_publication=dict(source=str(FSTAT.relative_to(ROOT)),source_sha256=sha(fstat),
                function='native_vfs_fstat',blocks=['clear','clear_byte','publish'],
                original_sha256=sha(original_blocks),adapted_sha256=sha(adapted_blocks),
                adaptations='private call names only; new entry passes admitted user offset, inode, size and zero clear index',
                inverse_renames_restore_exact_blocks=True),
            new_entry_sha256=sha(ENTRY),new_reader_adapter_sha256=sha(LOOKUP_READER),
            new_emit_entry_sha256=sha(EMIT_PREFIX),machine_code_authored_by_python=False),
        closed_graph=dict(objects=1,abi_records=1,rel32_calls=0,native_gate_capacity=24,
                          imports=0,ordinary_contract=1),
        shape=dict(functions=len(all_functions),blocks=len(re.findall(rb'^block ',source,re.M)),
            operation_and_terminator_lines=len(re.findall(rb'^  ',source,re.M)),source_bytes=len(source)),
        scope=dict(ordinary_caller_owned_buffers_only=True,exclusive_stable_snapshot_required=True,
            exact_accessible_nonaliasing_roots_are_caller_preconditions=True,
            pathname_and_output_may_overlap_inside_user=True,actual_user_memory_transport=False,
            processor_or_page_table_access=False,privileged_instructions=False,kernel_entry=False,
            syscall_execution=False,runtime_integrated=False,full_linux_pathname_or_link_semantics=False,
            symbolic_links=False,general_directory_traversal=False,mounted_ext2_metadata=False,
            at_empty_path=False,newfstatat=False,statx=False,smp=False),
        runtime_qualified=False,full_linux_acceptance='HOLD')
    return source,contract


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    source,contract=compose()
    abi=(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    if args.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        for path,data in [(SOURCE,source),(ABI,abi)]:
            temporary=path.with_suffix(path.suffix+'.new')
            temporary.write_bytes(data)
            temporary.replace(path)
    print(json.dumps(dict(status='PASS',source_sha256=sha(source),abi_sha256=sha(abi),**contract['shape'])))


if __name__=='__main__':
    main()
