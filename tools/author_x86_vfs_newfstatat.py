#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded newfstatat over resident regular files and their fixed root.

Twenty-two pathname-stat helpers retain their complete bodies through private
names and one explicit pathname-register adaptation. The newfstatat-private
resolver additionally collapses leading slashes within the captured name.
An exhausted all-slash absolute name selects the immutable resident root.
The unchanged native views compiler emits all machine code. No runtime or
transport is attached.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Newfstatat authoring requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import author_x86_vfs_path_stat as prior

SOURCE = ROOT/'src/x86_vfs_newfstatat.hepta'
ABI = ROOT/'compatibility/native-vfs-newfstatat-abi.json'
EXPORT = 'native_vfs_newfstatat'
PROFILE = 'hepta.hia.program.link-views.v1'
LINUX_LOCK = ROOT/'compatibility/linux-source-lock.json'
LINUX_COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
PINNED_SOURCE = '50f20db8d2b603d8c49c237c76117e7edac6d97dff703c7460f021639a26ccf0'
PINNED_ABI = 'e6dcff804764515d1cd2be3ed938326edaee2686153b4d871200164766352c05'
PINNED_AUTHOR = '8f2eadd598d30c852eca1cdf4736383173aca8ab644dbde3679e7c1b1a212a76'
sha = lambda raw: hashlib.sha256(raw).hexdigest()
functions, rename = prior.functions, prior.rename

PRIMARY_FILES = {
    'fs/stat.c': ('e03954c36b33e1b8c73087b383f4fbc76ae011a1',
        ['vfs_getattr_nosec:181-223', 'vfs_fstat:280-286', 'vfs_statx:345-367',
         'vfs_fstatat:369-379', 'newfstatat:535-547', 'do_statx:748-769']),
    'include/linux/fs.h': ('f155984f5bd04fb822033fd5003ab0d306e0cf1f',
        ['getname_maybe_null:2565-2574', 'filename_maybe_null_class:2589-2593']),
    'fs/namei.c': ('e45e30603215d3c65cc8c7509d56c02bdc5c27b0',
        ['do_getname:184-224', '__getname_maybe_null:240-254', '__set_nameidata:757-770',
         'path_init:2677-2784', 'filename_lookup:2834-2852']),
    'include/uapi/linux/fcntl.h': ('e43e3de3e9ee44a209448ebe1f907394a7c07ad6', ['AT_flags:130-149']),
    'include/linux/syscalls.h': ('8413b624ad4782b5456d0eb7f6743377df078fcc', ['__SC_CAST:126-135']),
    'arch/x86/include/asm/syscall_wrapper.h': ('7e88705e907f411b416d25e533e06623997555ea',
        ['SC_X86_64_REGS_TO_ARGS:55-59', '__SYSCALL_DEFINEx:223-235']),
    'Makefile': ('05c5b682ad50889915dcd3dd242e9eb00ae5d4a8', ['version:1-6']),
}

FD_OBJECT = b'''fn nfat_fd_object(state:readbuf,fd:u64) -> (u64) effects(read,trap) entry(start)
block start(state:readbuf,fd:u64)
  limit:u64 = const() {"value":8}
  covered:bool = compare.lt(fd,limit)
  branch covered valid(state,fd) badfd()
block valid(vs:readbuf,vfd:u64)
  good:bool = call(vs,vfd) {"function":"nfat_fd_valid"}
  branch good live(vs,vfd) internal()
block live(ls:readbuf,lfd:u64)
  stride:u64 = const() {"value":32}
  base:u64 = int.mul.wrap(lfd,stride)
  object_at:u64 = const() {"value":8}
  object:u64 = call(ls,base,object_at) {"function":"nfat_field"}
  zero:u64 = const() {"value":0}
  present:bool = compare.ne(object,zero)
  branch present found(object) badfd()
block found(object:u64)
  ret(object)
block badfd()
  value:u64 = const() {"value":18446744073709551607}
  ret(value)
block internal()
  value:u64 = const() {"value":18446744073709551611}
  ret(value)
end
'''

CAPTURE = b'''fn nfat_capture(q:readbuf,user:mutbuf,flags:u64) -> (u64) effects(read,trap) entry(start)
block start(q:readbuf,user:mutbuf,flags:u64)
  empty_flag:u64 = const() {"value":4096}
  has_empty:u64 = bit.and(flags,empty_flag)
  zero:u64 = const() {"value":0}
  enabled:bool = compare.ne(has_empty,zero)
  branch enabled pointer(q,user) ordinary(q,user)
block pointer(pq:readbuf,pu:mutbuf)
  pointer_at:u64 = const() {"value":32}
  pointer:u64 = call(pq,pointer_at) {"function":"nfat_request_at"}
  zero:u64 = const() {"value":0}
  null:bool = compare.eq(pointer,zero)
  branch null empty() address(pq,pu,pointer)
block address(aq:readbuf,au:mutbuf,apointer:u64)
  base:u64 = const() {"value":6291456}
  page:u64 = const() {"value":4096}
  above:bool = compare.ge(apointer,base)
  offset:u64 = int.sub.wrap(apointer,base)
  inside:bool = compare.lt(offset,page)
  good:bool = bool.and(above,inside)
  branch good first(aq,au,offset) ordinary(aq,au)
block first(fq:readbuf,fu:mutbuf,foffset:u64)
  at:usize = int.cast(foffset) {"mode":"wrap"}
  octet:u8 = buffer.load(fu,at)
  zero:u8 = const() {"value":0}
  is_empty:bool = compare.eq(octet,zero)
  branch is_empty empty() ordinary(fq,fu)
block ordinary(oq:readbuf,ou:mutbuf)
  value:u64 = call(oq,ou) {"function":"nfat_path_capture_name"}
  ret(value)
block empty()
  zero:u64 = const() {"value":0}
  ret(zero)
end
'''

ENTRY_HEAD = b'''fn native_vfs_newfstatat(q:readbuf,user:mutbuf,state:readbuf) -> (u64) effects(read,write,trap) entry(start)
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
  zero:u64 = const() {"value":0}
  number_full:u64 = call(nq,zero) {"function":"nfat_request_at"}
  mask:u64 = const() {"value":4294967295}
  number_low:u64 = bit.and(number_full,mask)
  wanted:u64 = const() {"value":262}
  known:bool = compare.eq(number_low,wanted)
  branch known capture(nq,nu,ns) unknown()
block capture(cq:readbuf,cu:mutbuf,cs:readbuf)
  fd_at:u64 = const() {"value":24}
  flags_at:u64 = const() {"value":64}
  fd_full:u64 = call(cq,fd_at) {"function":"nfat_request_at"}
  flags_full:u64 = call(cq,flags_at) {"function":"nfat_request_at"}
  mask:u64 = const() {"value":4294967295}
  fd:u64 = bit.and(fd_full,mask)
  flags:u64 = bit.and(flags_full,mask)
  name:u64 = call(cq,cu,flags) {"function":"nfat_capture"}
  graph_valid:bool = call(cs) {"function":"nfat_state_valid"}
  branch graph_valid captured(cq,cu,cs,fd,flags,name) internal()
block captured(cq:readbuf,cu:mutbuf,cs:readbuf,cfd:u64,cflags:u64,cname:u64)
  zero:u64 = const() {"value":0}
  signed_limit:u64 = const() {"value":2147483648}
  is_empty:bool = compare.eq(cname,zero)
  nonnegative_fd:bool = compare.lt(cfd,signed_limit)
  fast:bool = bool.and(is_empty,nonnegative_fd)
  branch fast descriptor(cq,cu,cs,cfd) flags(cq,cu,cs,cfd,cflags,cname)
block descriptor(dq:readbuf,du:mutbuf,ds:readbuf,dfd:u64)
  object:u64 = call(ds,dfd) {"function":"nfat_fd_object"}
  error_floor:u64 = const() {"value":9223372036854775808}
  bad:bool = compare.ge(object,error_floor)
  branch bad error(object) selected_descriptor(dq,du,ds,object)
block selected_descriptor(sq:readbuf,su:mutbuf,ss:readbuf,sobject:u64)
  ofd:u64 = call(sobject) {"function":"nfat_ofd_base"}
  inode_at:u64 = const() {"value":8}
  inode:u64 = call(ss,ofd,inode_at) {"function":"nfat_field"}
  jump pin(sq,su,ss,inode)
block flags(fq:readbuf,fu:mutbuf,fs:readbuf,ffd:u64,fflags:u64,fname:u64)
  allowed:u64 = const() {"value":30976}
  admitted:u64 = bit.and(fflags,allowed)
  good:bool = compare.eq(admitted,fflags)
  branch good capture_result(fq,fu,fs,ffd,fname) invalid()
block capture_result(rq:readbuf,ru:mutbuf,rs:readbuf,rfd:u64,rname:u64)
  error_floor:u64 = const() {"value":9223372036854775808}
  bad:bool = compare.ge(rname,error_floor)
  branch bad error(rname) namespace(rq,ru,rs,rfd,rname)
block namespace(nq:readbuf,nu:mutbuf,ns:readbuf,nfd:u64,nname:u64)
  good:bool = call(nq) {"function":"nfat_path_directory_valid"}
  branch good pathname(nq,nu,ns,nfd,nname) internal()
block pathname(pq:readbuf,pu:mutbuf,ps:readbuf,pfd:u64,pname:u64)
  zero:u64 = const() {"value":0}
  is_empty:bool = compare.eq(pname,zero)
  branch is_empty empty_directory(pq,pu,ps,pfd) nonempty(pq,pu,ps,pfd,pname)
block empty_directory(eq:readbuf,eu:mutbuf,es:readbuf,efd:u64)
  cwd:u64 = const() {"value":4294967196}
  is_cwd:bool = compare.eq(efd,cwd)
  root:u64 = const() {"value":3}
  branch is_cwd pin(eq,eu,es,root) badfd()
'''

ENTRY_TAIL = b'''block nonempty(eq:readbuf,eu:mutbuf,es:readbuf,efd:u64,ename:u64)
  pointer_at:u64 = const() {"value":32}
  pointer:u64 = call(eq,pointer_at) {"function":"nfat_request_at"}
  base:u64 = const() {"value":6291456}
  offset:u64 = int.sub.wrap(pointer,base)
  index:usize = int.cast(offset) {"mode":"wrap"}
  first:u8 = buffer.load(eu,index)
  slash:u8 = const() {"value":47}
  absolute:bool = compare.eq(first,slash)
  cwd:u64 = const() {"value":4294967196}
  is_cwd:bool = compare.eq(efd,cwd)
  supported_base:bool = bool.or(absolute,is_cwd)
  branch supported_base resolve(eq,eu,es,ename) relative_descriptor(es,efd)
block relative_descriptor(rs:readbuf,rfd:u64)
  object:u64 = call(rs,rfd) {"function":"nfat_fd_object"}
  error_floor:u64 = const() {"value":9223372036854775808}
  bad:bool = compare.ge(object,error_floor)
  branch bad error(object) not_directory()
block resolve(lq:readbuf,lu:mutbuf,ls:readbuf,lname:u64)
  inode:u64 = call(lq,lu,lname) {"function":"nfat_path_resolve"}
  error_floor:u64 = const() {"value":9223372036854775808}
  bad:bool = compare.ge(inode,error_floor)
  branch bad error(inode) pin(lq,lu,ls,inode)
block pin(pq:readbuf,pu:mutbuf,ps:readbuf,pinode:u64)
  good:bool = call(ps) {"function":"nfat_exec_pin_valid"}
  branch good writers(pq,pu,ps,pinode) internal()
block writers(wq:readbuf,wu:mutbuf,ws:readbuf,winode:u64)
  active_at:u64 = const() {"value":9008}
  active:u64 = call(ws,active_at) {"function":"nfat_state_at"}
  writer:bool = call(ws,active) {"function":"nfat_exec_writable"}
  branch writer internal() output(wq,wu,ws,winode)
block output(oq:readbuf,ou:mutbuf,os:readbuf,oinode:u64)
  output_at:u64 = const() {"value":40}
  address:u64 = call(oq,output_at) {"function":"nfat_request_at"}
  base:u64 = const() {"value":6291456}
  last:u64 = const() {"value":6295408}
  above:bool = compare.ge(address,base)
  below:bool = compare.le(address,last)
  good:bool = bool.and(above,below)
  branch good metadata(ou,os,oinode,address,base) fault()
block metadata(mu:mutbuf,ms:readbuf,minode:u64,maddress:u64,mbase:u64)
  root:u64 = const() {"value":3}
  is_cwd:bool = compare.eq(minode,root)
  branch is_cwd cwd_metadata(mu,maddress,mbase) regular_metadata(mu,ms,minode,maddress,mbase)
block cwd_metadata(cu:mutbuf,caddress:u64,cbase:u64)
  offset:u64 = int.sub.wrap(caddress,cbase)
  result:u64 = call(cu,offset) {"function":"nfat_cwd_emit"}
  ret(result)
block regular_metadata(mu:mutbuf,ms:readbuf,minode:u64,maddress:u64,mbase:u64)
  inode_base:u64 = call(minode) {"function":"nfat_inode_base"}
  size_at:u64 = const() {"value":8}
  size:u64 = call(ms,inode_base,size_at) {"function":"nfat_field"}
  offset:u64 = int.sub.wrap(maddress,mbase)
  result:u64 = call(mu,offset,minode,size) {"function":"nfat_emit"}
  ret(result)
block error(value:u64)
  ret(value)
block invalid()
  value:u64 = const() {"value":18446744073709551594}
  ret(value)
block unknown()
  value:u64 = const() {"value":18446744073709551578}
  ret(value)
block internal()
  value:u64 = const() {"value":18446744073709551611}
  ret(value)
block badfd()
  value:u64 = const() {"value":18446744073709551607}
  ret(value)
block not_directory()
  value:u64 = const() {"value":18446744073709551596}
  ret(value)
block fault()
  value:u64 = const() {"value":18446744073709551602}
  ret(value)
end
'''
ENTRY = ENTRY_HEAD + ENTRY_TAIL

CWD_SELECTION_BEFORE = b'''block pathname(pq:readbuf,pu:mutbuf,ps:readbuf,pfd:u64,pname:u64)
  zero:u64 = const() {"value":0}
  is_empty:bool = compare.eq(pname,zero)
  branch is_empty empty_directory(pfd) nonempty(pq,pu,ps,pfd,pname)
block empty_directory(efd:u64)
  cwd:u64 = const() {"value":4294967196}
  is_cwd:bool = compare.eq(efd,cwd)
  branch is_cwd unsupported() badfd()
'''

CWD_SELECTION_AFTER = b'''block pathname(pq:readbuf,pu:mutbuf,ps:readbuf,pfd:u64,pname:u64)
  zero:u64 = const() {"value":0}
  is_empty:bool = compare.eq(pname,zero)
  branch is_empty empty_directory(pq,pu,ps,pfd) nonempty(pq,pu,ps,pfd,pname)
block empty_directory(eq:readbuf,eu:mutbuf,es:readbuf,efd:u64)
  cwd:u64 = const() {"value":4294967196}
  is_cwd:bool = compare.eq(efd,cwd)
  root:u64 = const() {"value":3}
  branch is_cwd pin(eq,eu,es,root) badfd()
'''

CWD_METADATA_BEFORE = b'''block metadata(mu:mutbuf,ms:readbuf,minode:u64,maddress:u64,mbase:u64)
  inode_base:u64 = call(minode) {"function":"nfat_inode_base"}
  size_at:u64 = const() {"value":8}
  size:u64 = call(ms,inode_base,size_at) {"function":"nfat_field"}
  offset:u64 = int.sub.wrap(maddress,mbase)
  result:u64 = call(mu,offset,minode,size) {"function":"nfat_emit"}
  ret(result)
'''

CWD_METADATA_AFTER = b'''block metadata(mu:mutbuf,ms:readbuf,minode:u64,maddress:u64,mbase:u64)
  root:u64 = const() {"value":3}
  is_cwd:bool = compare.eq(minode,root)
  branch is_cwd cwd_metadata(mu,maddress,mbase) regular_metadata(mu,ms,minode,maddress,mbase)
block cwd_metadata(cu:mutbuf,caddress:u64,cbase:u64)
  offset:u64 = int.sub.wrap(caddress,cbase)
  result:u64 = call(cu,offset) {"function":"nfat_cwd_emit"}
  ret(result)
block regular_metadata(mu:mutbuf,ms:readbuf,minode:u64,maddress:u64,mbase:u64)
  inode_base:u64 = call(minode) {"function":"nfat_inode_base"}
  size_at:u64 = const() {"value":8}
  size:u64 = call(ms,inode_base,size_at) {"function":"nfat_field"}
  offset:u64 = int.sub.wrap(maddress,mbase)
  result:u64 = call(mu,offset,minode,size) {"function":"nfat_emit"}
  ret(result)
'''

CWD_UNSUPPORTED_BEFORE = b'''block unsupported()
  value:u64 = const() {"value":18446744073709551521}
  ret(value)
'''

CWD_BASE_SOURCE_SHA256 = '237f383083a5827574297fedbb5ef683056ebe9cd1a51ecd1d212590864677a5'
CWD_BASE_ENTRY_SHA256 = '2bbe2d7d64e8fc122e4c31189ddb1d0f362fc0a595a85a9d9cc7067f2d0b0f7b'


CWD_WORDS = (1, 3, 2, 0o040755, 0, 0, 96, 4096) + (0,) * 10
CWD_EMIT = b'''fn nfat_cwd_emit(user:mutbuf,offset:u64) -> (u64) effects(read,write,trap) entry(start)
block start(user:mutbuf,offset:u64)
''' + ''.join(
    f'  at_{index}:u64 = const() {{"value":{index * 8}}}\n'
    f'  address_{index}:u64 = int.add.wrap(offset,at_{index})\n'
    f'  value_{index}:u64 = const() {{"value":{value}}}\n'
    f'  written_{index}:u32 = call(user,address_{index},value_{index}) {{"function":"nfat_write_word"}}\n'
    for index, value in enumerate(CWD_WORDS)).encode() + b'''  success:u64 = const() {"value":0}
  ret(success)
end
'''


def unique_block_values(raw):
    """Give newly authored block values unique function-local SSA names."""
    text=raw.decode();lines=text.splitlines(keepends=True)
    starts=[i for i,line in enumerate(lines) if line.startswith('block ')]
    result=[lines[0]];entry_names=None
    def values(text,names):
        return re.sub(r'\b[A-Za-z_][A-Za-z_0-9]*\b',lambda m:names.get(m.group(),m.group()),text)
    for position,start in enumerate(starts):
        end=starts[position+1] if position+1<len(starts) else len(lines)
        match=re.fullmatch(r'block ([A-Za-z_0-9]+)\(([^)]*)\)\n',lines[start]);assert match
        label,params=match.groups()
        params_names=re.findall(r'([A-Za-z_0-9]+):[A-Za-z_0-9]+',params)
        definitions=[m.group(1) for line in lines[start+1:end]
            if (m:=re.match(r'  ([A-Za-z_0-9]+):[A-Za-z_0-9]+ = ',line))]
        all_names=params_names+definitions;assert len(all_names)==len(set(all_names))
        names={name:label+'__'+name for name in all_names}
        if position==0:entry_names=names
        result.append('block '+label+'('+values(params,names)+')\n')
        for line in lines[start+1:end]:
            if ' = ' in line:
                left,right=line.split(' = ',1)
                at=right.index('(');close=right.index(')',at)
                result.append(values(left,names)+' = '+right[:at+1]+values(right[at+1:close],names)+right[close:])
            elif line.startswith('  branch '):
                m=re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)\n',line);assert m
                condition,yes,ya,no,na=m.groups()
                result.append('  branch '+values(condition,names)+' '+yes+'('+values(ya,names)+') '+no+'('+values(na,names)+')\n')
            elif line.startswith(('  jump ','  ret(')):
                at=line.index('(');close=line.index(')',at)
                result.append(line[:at+1]+values(line[at+1:close],names)+line[close:])
            else:
                assert line=='end\n',line
                result.append(line)
    header=result[0];at=header.index('(');close=header.index(')',at)
    result[0]=header[:at+1]+values(header[at+1:close],entry_names)+header[close:]
    return ''.join(result).encode()


ENTRY, CAPTURE, FD_OBJECT = map(unique_block_values,(ENTRY,CAPTURE,FD_OBJECT))

assert ENTRY_HEAD.count(CWD_SELECTION_AFTER) == 1
assert ENTRY_TAIL.count(CWD_METADATA_AFTER) == 1
assert ENTRY_TAIL.count(b'block fault()\n') == 1
assert CWD_UNSUPPORTED_BEFORE not in ENTRY_TAIL
PRE_CWD_ENTRY_HEAD = ENTRY_HEAD.replace(CWD_SELECTION_AFTER, CWD_SELECTION_BEFORE, 1)
PRE_CWD_ENTRY_TAIL = ENTRY_TAIL.replace(CWD_METADATA_AFTER, CWD_METADATA_BEFORE, 1)
PRE_CWD_ENTRY_TAIL = PRE_CWD_ENTRY_TAIL.replace(b'block fault()\n',
    CWD_UNSUPPORTED_BEFORE + b'block fault()\n', 1)
PRE_CWD_ENTRY = unique_block_values(PRE_CWD_ENTRY_HEAD + PRE_CWD_ENTRY_TAIL)
assert sha(PRE_CWD_ENTRY) == CWD_BASE_ENTRY_SHA256


RESOLVE_SINGLE_SLASH = b'''  branch start_absolute component(start_q,start_u,start_next,start_shorter) relative(start_q,start_u,start_offset,start_length)
'''
RESOLVE_LEADING_SLASHES = b'''  branch start_absolute leading_slashes(start_q,start_u,start_next,start_shorter) relative(start_q,start_u,start_offset,start_length)
block leading_slashes(slashes_q:readbuf,slashes_u:mutbuf,slashes_offset:u64,slashes_length:u64)
  slashes_zero:u64 = const() {"value":0}
  slashes_more:bool = compare.ne(slashes_length,slashes_zero)
  branch slashes_more leading_slash_byte(slashes_q,slashes_u,slashes_offset,slashes_length) unsupported()
block leading_slash_byte(slash_byte_q:readbuf,slash_byte_u:mutbuf,slash_byte_offset:u64,slash_byte_length:u64)
  slash_byte_index:usize = int.cast(slash_byte_offset) {"mode":"wrap"}
  slash_byte_value:u8 = buffer.load(slash_byte_u,slash_byte_index)
  slash_byte_slash:u8 = const() {"value":47}
  slash_byte_is_slash:bool = compare.eq(slash_byte_value,slash_byte_slash)
  branch slash_byte_is_slash leading_slash_next(slash_byte_q,slash_byte_u,slash_byte_offset,slash_byte_length) component(slash_byte_q,slash_byte_u,slash_byte_offset,slash_byte_length)
block leading_slash_next(slash_next_q:readbuf,slash_next_u:mutbuf,slash_next_offset:u64,slash_next_length:u64)
  slash_next_one:u64 = const() {"value":1}
  slash_next_offset_value:u64 = int.add.wrap(slash_next_offset,slash_next_one)
  slash_next_length_value:u64 = int.sub.wrap(slash_next_length,slash_next_one)
  jump leading_slashes(slash_next_q,slash_next_u,slash_next_offset_value,slash_next_length_value)
'''


ROOT_PATH_BASE_COMMIT = 'b83547170fa662664b949d0a1e85c1751815fe98'
ROOT_PATH_BASE_SOURCE_SHA256 = '3da42e312f657d793c0279b5121a57463341e751254ffa139faf2732f604f03d'
ROOT_PATH_BASE_ABI_SHA256 = 'ca813fa57f93586db6805958a9167e5e43ef39fc66f11349892bbee85e729d6e'
ROOT_PATH_BASE_RESOLVER_SHA256 = '52760274f408889126b7c405584a3948c221b02780095c8816c98be68bd9f29b'
ROOT_PATH_BEFORE = b'''  branch slashes_more leading_slash_byte(slashes_q,slashes_u,slashes_offset,slashes_length) unsupported()
'''
ROOT_PATH_AFTER = b'''  branch slashes_more leading_slash_byte(slashes_q,slashes_u,slashes_offset,slashes_length) absolute_root()
block absolute_root()
  absolute_root_inode:u64 = const() {"value":3}
  ret(absolute_root_inode)
'''


def apply_root_path_delta(raw):
    assert raw.count(ROOT_PATH_BEFORE) == 1 and ROOT_PATH_AFTER not in raw
    return raw.replace(ROOT_PATH_BEFORE, ROOT_PATH_AFTER, 1)


def undo_root_path_delta(raw):
    assert raw.count(ROOT_PATH_AFTER) == 1 and ROOT_PATH_BEFORE not in raw
    return raw.replace(ROOT_PATH_AFTER, ROOT_PATH_BEFORE, 1)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def compose():
    parent_source, parent_contract = prior.compose()
    assert prior.SOURCE.read_bytes() == parent_source and sha(parent_source) == PINNED_SOURCE
    assert prior.ABI.read_bytes() == encoded(parent_contract) and sha(encoded(parent_contract)) == PINNED_ABI
    assert sha(Path(prior.__file__).read_bytes()) == PINNED_AUTHOR
    linux = json.loads(LINUX_LOCK.read_bytes())['linux']
    assert (linux['version'], linux['commit']) == ('7.3.4', LINUX_COMMIT)
    selected = {name: body for name, body in functions(parent_source).items() if name.startswith('pst_')}
    assert len(selected) == 23
    names = {name: 'nfat_' + name[len('pst_'):] for name in selected}
    old_reader = b'  actual_path:u64 = const() {"value":24}\n'
    new_reader = b'  actual_path:u64 = const() {"value":32}\n'
    retained, proofs, modified = [], {}, {}
    for name, body in selected.items():
        adapted = rename(body, names)
        reader = name == 'pst_path_request_at'
        resolver = name == 'pst_path_resolve'
        if reader:
            assert adapted.count(old_reader) == 1
            adapted = adapted.replace(old_reader, new_reader, 1)
        if resolver:
            assert adapted.count(RESOLVE_SINGLE_SLASH) == 1
            adapted = adapted.replace(RESOLVE_SINGLE_SLASH, RESOLVE_LEADING_SLASHES, 1)
            assert sha(adapted) == ROOT_PATH_BASE_RESOLVER_SHA256
            adapted = apply_root_path_delta(adapted)
        inverse = adapted.replace(new_reader, old_reader, 1) if reader else adapted
        if resolver:
            inverse = undo_root_path_delta(inverse)
            assert inverse.count(RESOLVE_LEADING_SLASHES) == 1
            inverse = inverse.replace(RESOLVE_LEADING_SLASHES, RESOLVE_SINGLE_SLASH, 1)
        assert rename(inverse, {new: old for old, new in names.items()}) == body
        retained.append(adapted)
        proof = dict(private_name=names[name], original_sha256=sha(body),
            original_bytes=len(body), adapted_sha256=sha(adapted), adapted_bytes=len(adapted),
            inverse_restores_complete_body=True,
            adaptations=['private function and call names'] +
                (['actual_path constant 24 to 32 in explicit private request reader'] if reader else []))
        if resolver:
            proof['adaptations'].append('bounded leading-slash collapse after unchanged pathname capture')
            proof['adaptations'].append('all-slash absolute exhaustion selects immutable resident root inode 3')
            proof['functional_semantics_changed'] = True
            modified[name] = proof
        else:
            proofs[name] = proof
    assert len(proofs) == 22 and set(modified) == {'pst_path_resolve'}
    header = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n').encode()
    source = header + ENTRY + CAPTURE + FD_OBJECT + CWD_EMIT + b''.join(retained)
    final = functions(source)
    assert len(final) == 27 and set(final) == {
        EXPORT, 'nfat_capture', 'nfat_fd_object', 'nfat_cwd_emit', *names.values()}
    assert source.count(ENTRY) == source.count(CWD_EMIT) == 1
    before_root_paths = undo_root_path_delta(source)
    assert sha(before_root_paths) == ROOT_PATH_BASE_SOURCE_SHA256
    before_root_functions = functions(before_root_paths)
    assert sum(final[name] == body for name, body in before_root_functions.items()) == 26
    restored = before_root_paths.replace(ENTRY, PRE_CWD_ENTRY, 1).replace(CWD_EMIT, b'', 1)
    assert sha(restored) == CWD_BASE_SOURCE_SHA256
    assert not any(token in source for token in (b'import ', b'x86.', b'privilege', b'atomic', b'borrow.'))
    assert set(re.findall(rb'"function":"([^"]+)"', source)) <= {name.encode() for name in final}
    assert source.count(b'buffer.store(') == 2
    assert all(b'buffer.store(' not in body for name, body in final.items()
        if name not in ('nfat_emit', 'nfat_write_word'))
    shape = dict(functions=len(final), blocks=len(re.findall(rb'^block ', source, re.M)),
        operation_and_terminator_lines=len(re.findall(rb'^  \S', source, re.M)), source_bytes=len(source))
    assert shape['functions'] < 128 and shape['blocks'] < 1536
    assert shape['operation_and_terminator_lines'] < 8192 and len(source) < 1048576
    contract = dict(
        schema='heptakernel.native-vfs-newfstatat-abi.v2', source=str(SOURCE.relative_to(ROOT)),
        source_sha256=sha(source), profile=PROFILE, export=EXPORT,
        arguments=['q:readbuf', 'user:mutbuf', 'state:readbuf'], root_bytes=[224,4096,9024],
        result='u64', effects=['read','write','trap'], effect_mask=14, scalar_register_words=6,
        syscalls=[262], syscall_number_low32=True,
        register_offsets=dict(number=0, dirfd=24, pathname=32, output=40, flags=64),
        dirfd_signed_low32=True, flags_low32=True, pathname_and_output_full_width=True,
        unrelated_registers_ignored=True,
        q=dict(bytes=224, saved=[0,128], namespace=[128,96], readonly=True),
        namespace=parent_contract['namespace'], metadata=parent_contract['metadata'],
        resident_root=dict(
            owner='resident filesystem namespace owner; object defined by this component contract',
            cwd_binding='AT_FDCWD is permanently bound to this root for the admitted resident namespace instance',
            caller_supplies_namespace_snapshot_of_this_root=True,
            immutable=True, clockless=True, cwd_changes_supported=False,
            stat_device=1, stat_inode=3, canonical_inode_ids=[1,2],
            stat_identity_outside_canonical_inode_slots=True,
            selected_before_canonical_inode_addressing=True,
            no_fd_or_ofd_representation=True, no_additional_state_bytes=True,
            namespace_bytes=96, namespace_rows=2, namespace_row_bytes=48,
            namespace_child_inode_ids=[1,2], nonempty_path_policy_unchanged=False,
            regular_component_policy_unchanged=True, all_slash_absolute_root_supported=True,
            mounted_ext2_identity_or_metadata=False),
        cwd_metadata=dict(device=1, inode=3, nlink=2, mode=0o040755, uid=0, gid=0,
            rdev=0, size=96, blksize=4096, blocks=0,
            fields=parent_contract['metadata']['fields'],
            ownership_policy='root created with uid 0 and gid 0; not inferred from caller credentials',
            link_policy='fixed root self and parent links; namespace children are regular files',
            size_policy='two resident namespace records of 48 bytes; implicit self and parent links are not stored records',
            block_policy='virtual directory metadata has no allocated data blocks',
            timestamp_policy='immutable clockless resident root; all timestamp pairs are zero',
            timestamps_and_padding_and_reserved_zero=True,
            metadata_is_component_defined_not_observed_ext2=True),
        output=parent_contract['output'],
        flags=dict(normal_allowed_mask=0x7900, AT_SYMLINK_NOFOLLOW=0x100,
            AT_NO_AUTOMOUNT=0x800, AT_EMPTY_PATH=0x1000, AT_STATX_SYNC_TYPE=0x6000,
            admitted_normal_combinations=32, admitted_sync_values=[0,0x2000,0x4000,0x6000],
            nofollow_and_no_automount_noop_for_resident_regular_namespace=True,
            sync_flags_no_remote_or_timestamp_semantics=True,
            combined_sync_rejection_in_statx_not_newfstatat=True,
            normal_invalid_mask_result=-22, normal_mask_precedes_retained_capture_error=True,
            empty_nonnegative_fd_fast_path_skips_every_flag_mask_check=True),
        closed_graph=dict(objects=1, abi_records=1, rel32_calls=0, native_gate_capacity=24,
            imports=0, ordinary_contract=1), shape=shape,
        refusal_preserves_all_roots=True, success_preserves_request_and_complete_state=True,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    contract.update(
        pathname=dict(virtual_window=[0x600000,0x601000], maximum_scan_bytes=64,
            successful_nonempty_name_bytes=[1,63], leading_slashes_collapsed=True,
            leading_slash_scan=dict(bound='captured pathname length', maximum_additional_reads=62,
                remaining_checked_before_load=True, remaining_strictly_decreases=True,
                reads_nul=False, only_slashes_result=0),
            absolute_root_path=dict(slash_count_range=[1,63], result=0, inode=3,
                dirfd_ignored=True, requires_at_empty_path=False, namespace_checked=True,
                metadata='cwd_metadata', selected_before_canonical_inode_addressing=True,
                pin_writer_and_output_checked=True),
            pathname_null_is_empty_only_with_at_empty_path=True,
            first_nul_is_empty_only_with_at_empty_path=True,
            empty_without_flag_result=-2, null_without_flag_result=-14,
            missing_result=-2, unterminated_64_result=-36,
            page_end_before_64_and_before_nul_result=-14,
            scan_limit_checked_before_next_page_boundary=True,
            empty_fast_path=dict(requires_at_empty_path=True, nonnegative_signed_dirfd=True,
                namespace_ignored=True, unknown_flags_ignored=True,
                fd_range=[0,7], live_regular_fd_required=True, bad_fd_result=-9),
            empty_negative_dirfd=dict(namespace_checked=True, at_fdcwd_result=0,
                other_negative_result=-9, directory_metadata_supported=True,
                fixed_resident_root_only=True, pin_writer_and_output_checked=True),
            nonempty_dirfd=dict(absolute_ignores_dirfd=True, relative_at_fdcwd_low32=0xffffff9c,
                relative_invalid_fd_result=-9, relative_live_regular_fd_result=-20,
                relative_fd_checked_before_bounded_component_syntax=True),
            internal_or_trailing_slash_or_dot_or_dotdot_result=-95,
            absolute_unsupported_syntax_ignores_invalid_or_regular_dirfd=True),
        state=dict(bytes=9024, canonical_bytes=8992, pin=[8992,32], readonly=True,
            complete_canonical_graph_guard_before_both_paths=True,
            graph_guard_precedes_flags_and_retained_capture_errors=True,
            pin_and_writer_checked_only_after_live_fd_successful_lookup_or_fixed_cwd=True,
            active_executable_writer_is_invalid_state=True,
            named_lookup_needs_no_free_fd_or_generation=True,
            open_close_operations=0, fd_ofd_reference_cursor_and_generation_changes=0),
        statuses=dict(success=0, wrong_root_extent_or_normal_invalid_flags=-22,
            unsupported_syscall=-38, invalid_graph_namespace_pin_or_writer=-5,
            pathname_or_output_fault=-14, missing_or_unflagged_empty_path=-2,
            unterminated_bounded_name=-36, unsupported_component=-95,
            invalid_or_missing_fd=-9, relative_regular_fd=-20),
        precedence=dict(common=['exact root extents','low32 syscall number',
            'capture attempt with AT_EMPTY_PATH NULL/first-NUL handling','whole canonical graph'],
            fast=['captured empty and signed-low32 nonnegative dirfd','covered live regular FD',
                'execution pin','absence of active executable writer','complete output interval',
                'read current inode size and publish exact stat bytes'],
            normal=['normal low32 flags mask 0x7900','retained capture error',
                'complete dynamic namespace','empty-negative-dirfd or nonempty dirfd/path-form decision',
                'bounded leading-slash collapse selects all-slash root or checks component syntax and inode lookup','execution pin',
                'absence of active executable writer','complete output interval',
                'read current regular inode size or select immutable resident root and publish exact stat bytes'],
            cwd=['normal low32 flags mask 0x7900','retained capture error',
                'complete dynamic namespace','empty AT_FDCWD selects fixed resident root',
                'execution pin','absence of active executable writer','complete output interval',
                'publish immutable resident root without canonical inode addressing'],
            root_path=['normal low32 flags mask 0x7900','retained capture error',
                'complete dynamic namespace','absolute pathname ignores dirfd',
                'bounded all-slash exhaustion selects fixed resident root',
                'execution pin','absence of active executable writer','complete output interval',
                'publish immutable resident root without canonical inode addressing']),
        private_path_reader=dict(original_actual_path_offset=24, actual_path_offset=32,
            old_selector_32_reads_actual_path=True, old_selector_24_returns_implicit_at_fdcwd=True,
            actual_dirfd_admitted_before_retained_resolver=True,
            predicates_control_flow_and_view_types_unchanged=True),
        scope=dict(ordinary_caller_owned_buffers_only=True, exclusive_stable_snapshot_required=True,
            exact_accessible_nonaliasing_roots_are_caller_preconditions=True,
            pathname_and_output_may_overlap_inside_user=True, actual_user_memory_transport=False,
            processor_or_page_table_access=False, privileged_instructions=False, kernel_entry=False,
            syscall_execution=False, runtime_integrated=False, full_linux_pathname_or_link_semantics=False,
            symbolic_links=False, general_directory_traversal=False, at_empty_path_regular_fd=True,
            at_empty_path_directory_metadata=True, fixed_resident_cwd_only=True,
            all_slash_absolute_root=True,
            directory_fds=False, mutable_cwd=False, mounted_ext2_metadata=False, statx=False, smp=False))
    contract.update(
        source_lineage=dict(published_parent_commit='a05e12f796a7f3f776c98923412c936b76b75eb0',
            source=str(prior.SOURCE.relative_to(ROOT)), source_sha256=PINNED_SOURCE,
            abi=str(prior.ABI.relative_to(ROOT)), abi_sha256=PINNED_ABI,
            author=str(Path(prior.__file__).relative_to(ROOT)), author_sha256=PINNED_AUTHOR,
            retained_helpers=proofs, retained_helper_count=22,
            modified_helpers=modified, modified_helper_count=1,
            parent_fstat_and_open_lineage_sha256=sha(encoded(parent_contract['source_lineage'])),
            new_entry_sha256=sha(ENTRY), new_capture_sha256=sha(CAPTURE), new_fd_object_sha256=sha(FD_OBJECT),
            new_cwd_emit_sha256=sha(CWD_EMIT),
            root_path_increment=dict(base_commit=ROOT_PATH_BASE_COMMIT,
                base_source_sha256=ROOT_PATH_BASE_SOURCE_SHA256,
                base_abi_sha256=ROOT_PATH_BASE_ABI_SHA256,
                base_resolver_sha256=ROOT_PATH_BASE_RESOLVER_SHA256,
                new_resolver_sha256=sha(final['nfat_path_resolve']),
                modified_function='nfat_path_resolve', added_functions=0,
                unchanged_function_count=26, complete_inverse_restores_base=True,
                delta_before_sha256=sha(ROOT_PATH_BEFORE), delta_after_sha256=sha(ROOT_PATH_AFTER),
                inverse='replace ROOT_PATH_AFTER with ROOT_PATH_BEFORE exactly once',
                inverse_order=['root-path', 'resident-cwd', 'leading-slashes']),
            resident_cwd_increment=dict(base_source_sha256=CWD_BASE_SOURCE_SHA256,
                base_entry_sha256=CWD_BASE_ENTRY_SHA256,
                replaced_entry='native_vfs_newfstatat', added_function='nfat_cwd_emit',
                unchanged_function_count=25, complete_inverse_restores_base=True,
                inverse='replace ENTRY with PRE_CWD_ENTRY and remove CWD_EMIT exactly once'),
            machine_code_authored_by_python=False),
        linux_reference=dict(version='7.3.4', commit=LINUX_COMMIT,
            source_lock=str(LINUX_LOCK.relative_to(ROOT)), source_lock_sha256=sha(LINUX_LOCK.read_bytes()),
            files={path:dict(blob_sha=blob,url='https://github.com/gregkh/linux/blob/'+LINUX_COMMIT+'/'+path,
                relevant_ranges=ranges) for path,(blob,ranges) in PRIMARY_FILES.items()},
            direct_primary_source_read=True, actual_linux_execution=False,
            canonical_graph_and_namespace_guards_are_component_protocol=True,
            bounded_64_byte_capture_and_fixed_resident_namespace_policy_are_component_limits=True,
            fixed_resident_root_metadata_is_component_policy=True))
    return source, contract


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args();source,contract=compose()
    if args.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==encoded(contract)
    else:
        for path,raw in ((SOURCE,source),(ABI,encoded(contract))):
            temporary=path.with_suffix(path.suffix+'.new')
            temporary.write_bytes(raw);temporary.replace(path)
    print(json.dumps(dict(status='PASS',source_sha256=sha(source),abi_sha256=sha(encoded(contract)),
        native_calls=0,guest_boots=0,**contract['shape']),sort_keys=True))


if __name__=='__main__':
    main()

