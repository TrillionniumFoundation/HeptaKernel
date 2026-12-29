#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive an ordinary borrowed-view vector/stack owner for the default layout."""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=ROOT/'src/vfs_exec_image.hepta'
ORIGINAL_GIT_BLOB='93c7c790873be5738df4d76e6411c072a6a0154d'
SOURCE=ROOT/'src/disk_init_production_exec_vectors_v1.hepta'
NAMES=('exec_vector_arguments','exec_vector_scan','exec_string_size','exec_stack_vectors',
    'exec_stack_argv','exec_stack_address','exec_stack_vector_copy','exec_stack_string_copy',
    'exec_user_word','exec_user_span','exec_stack_pointer','exec_stack_word')
MAIN="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_disk_init_production_exec_vectors_v1)\nfn native_disk_init_production_exec_vectors_v1(q:readbuf,r:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(q:readbuf,r:mutbuf)\n  qn:usize = buffer.len(q)\n  rn:usize = buffer.len(r)\n  qw:usize = const() {\"value\":4152}\n  rw:usize = const() {\"value\":4224}\n  qa:bool = compare.eq(qn,qw)\n  ra:bool = compare.eq(rn,rw)\n  shapes:bool = bool.and(qa,ra)\n  branch shapes request(q,r) invalid()\nblock request(request_q:readbuf,request_r:mutbuf)\n  valid:bool = call(request_q) {\"function\":\"pv_request\"}\n  branch valid scan(request_q,request_r) invalid()\nblock scan(scan_q:readbuf,scan_r:mutbuf)\n  plan:u64 = call(scan_q) {\"function\":\"pv_vector_arguments\"}\n  high:u64 = const() {\"value\":9223372036854775808}\n  failed:bool = compare.ge(plan,high)\n  branch failed done(plan) materialize(scan_q,scan_r,plan)\nblock materialize(materialize_q:readbuf,materialize_r:mutbuf,materialize_plan:u64)\n  zero:usize = const() {\"value\":0}\n  size:usize = const() {\"value\":4224}\n  octet:u8 = const() {\"value\":0}\n  _ = buffer.fill_range(materialize_r,zero,size,octet)\n  at:u64 = const() {\"value\":32}\n  entry:u64 = call(materialize_q,at) {\"function\":\"pv_read\"}\n  built:u32 = call(materialize_q,materialize_r,materialize_plan,entry) {\"function\":\"pv_stack_vectors\"}\n  status:u64 = call(materialize_r,materialize_plan,entry) {\"function\":\"pv_finish\"}\n  ret(status)\nblock invalid()\n  einval:u64 = const() {\"value\":18446744073709551594}\n  ret(einval)\nblock done(done_error:u64)\n  ret(done_error)\nend\nfn pv_request(q:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(q:readbuf)\n  z:u64 = const() {\"value\":0}\n  a8:u64 = const() {\"value\":8}\n  a32:u64 = const() {\"value\":32}\n  a40:u64 = const() {\"value\":40}\n  a48:u64 = const() {\"value\":48}\n  v:u64 = call(q,z) {\"function\":\"pv_read\"}\n  n:u64 = call(q,a8) {\"function\":\"pv_read\"}\n  e:u64 = call(q,a32) {\"function\":\"pv_read\"}\n  p:u64 = call(q,a40) {\"function\":\"pv_read\"}\n  r:u64 = call(q,a48) {\"function\":\"pv_read\"}\n  one:u64 = const() {\"value\":1}\n  nr:u64 = const() {\"value\":59}\n  low:u64 = const() {\"value\":1073741824}\n  high:u64 = const() {\"value\":1073745920}\n  phdr:u64 = const() {\"value\":1073741888}\n  av:bool = compare.eq(v,one)\n  an:bool = compare.eq(n,nr)\n  al:bool = compare.ge(e,low)\n  ah:bool = compare.lt(e,high)\n  ap:bool = compare.eq(p,phdr)\n  ar:bool = compare.eq(r,z)\n  x1:bool = bool.and(av,an)\n  x2:bool = bool.and(al,ah)\n  x3:bool = bool.and(ap,ar)\n  x4:bool = bool.and(x1,x2)\n  okay:bool = bool.and(x4,x3)\n  ret(okay)\nend\nfn pv_finish(r:mutbuf,plan:u64,entry:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(r:mutbuf,plan:u64,entry:u64)\n  mask:u64 = const() {\"value\":65535}\n  shift32:u64 = const() {\"value\":32}\n  shift16:u64 = const() {\"value\":16}\n  ab:u64 = int.shr.checked(plan,shift32)\n  eb:u64 = int.shr.checked(plan,shift16)\n  argc:u64 = bit.and(ab,mask)\n  envc:u64 = bit.and(eb,mask)\n  bytes:u64 = bit.and(plan,mask)\n  sp:u64 = call(plan) {\"function\":\"pv_stack_pointer\"}\n  zero:u64 = const() {\"value\":0}\n  one:u64 = const() {\"value\":1}\n  qsize:u64 = const() {\"value\":4152}\n  rsize:u64 = const() {\"value\":4224}\n  phdr:u64 = const() {\"value\":1073741888}\n  a8:u64 = const() {\"value\":8}\n  a16:u64 = const() {\"value\":16}\n  a24:u64 = const() {\"value\":24}\n  a32:u64 = const() {\"value\":32}\n  a40:u64 = const() {\"value\":40}\n  a48:u64 = const() {\"value\":48}\n  a56:u64 = const() {\"value\":56}\n  a64:u64 = const() {\"value\":64}\n  a72:u64 = const() {\"value\":72}\n  a80:u64 = const() {\"value\":80}\n  w1:u32 = call(r,a8,one) {\"function\":\"pv_put\"}\n  w2:u32 = call(r,a16,qsize) {\"function\":\"pv_put\"}\n  w3:u32 = call(r,a24,rsize) {\"function\":\"pv_put\"}\n  w4:u32 = call(r,a32,argc) {\"function\":\"pv_put\"}\n  w5:u32 = call(r,a40,envc) {\"function\":\"pv_put\"}\n  w6:u32 = call(r,a48,bytes) {\"function\":\"pv_put\"}\n  w7:u32 = call(r,a56,sp) {\"function\":\"pv_put\"}\n  w8:u32 = call(r,a64,entry) {\"function\":\"pv_put\"}\n  w9:u32 = call(r,a72,phdr) {\"function\":\"pv_put\"}\n  w10:u32 = call(r,a80,plan) {\"function\":\"pv_put\"}\n  ready:u64 = const() {\"value\":3544386054146837320}\n  published:u32 = call(r,zero,ready) {\"function\":\"pv_put\"}\n  ret(zero)\nend\n"
HELPERS="fn pv_read(q:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)\nblock start(q:readbuf,at:u64)\n  zero:u64 = const() {\"value\":0}\n  jump loop(q,at,zero,zero)\nblock loop(loop_q:readbuf,loop_at:u64,loop_i:u64,loop_word:u64)\n  eight:u64 = const() {\"value\":8}\n  more:bool = compare.lt(loop_i,eight)\n  branch more byte(loop_q,loop_at,loop_i,loop_word) done(loop_word)\nblock byte(byte_q:readbuf,byte_at:u64,byte_i:u64,byte_word:u64)\n  offset:u64 = int.add.wrap(byte_at,byte_i)\n  index:usize = int.cast(offset) {\"mode\":\"wrap\"}\n  value:u8 = buffer.load(byte_q,index)\n  full:u64 = int.cast(value) {\"mode\":\"wrap\"}\n  bits:u64 = const() {\"value\":8}\n  shift:u64 = int.mul.wrap(byte_i,bits)\n  part:u64 = int.shl.checked(full,shift)\n  combined:u64 = bit.or(byte_word,part)\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(byte_i,one)\n  jump loop(byte_q,byte_at,next,combined)\nblock done(done_word:u64)\n  ret(done_word)\nend\nfn pv_put(r:mutbuf,at:u64,value:u64) -> (u32) effects(write,trap) entry(start)\nblock start(r:mutbuf,at:u64,value:u64)\n  zero:u64 = const() {\"value\":0}\n  jump loop(r,at,value,zero)\nblock loop(loop_r:mutbuf,loop_at:u64,loop_value:u64,loop_i:u64)\n  eight:u64 = const() {\"value\":8}\n  more:bool = compare.lt(loop_i,eight)\n  branch more byte(loop_r,loop_at,loop_value,loop_i) done()\nblock byte(byte_r:mutbuf,byte_at:u64,byte_value:u64,byte_i:u64)\n  offset:u64 = int.add.wrap(byte_at,byte_i)\n  index:usize = int.cast(offset) {\"mode\":\"wrap\"}\n  bits:u64 = const() {\"value\":8}\n  shift:u64 = int.mul.wrap(byte_i,bits)\n  shifted:u64 = int.shr.checked(byte_value,shift)\n  octet:u8 = int.cast(shifted) {\"mode\":\"wrap\"}\n  _ = buffer.store(byte_r,index,octet)\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(byte_i,one)\n  jump loop(byte_r,byte_at,byte_value,next)\nblock done()\n  code:u32 = const() {\"value\":0}\n  ret(code)\nend\nfn pv_byte(q:readbuf,at:u64) -> (u8) effects(read,trap) entry(start)\nblock start(q:readbuf,at:u64)\n  index:usize = int.cast(at) {\"mode\":\"wrap\"}\n  value:u8 = buffer.load(q,index)\n  ret(value)\nend\nfn pv_store_byte(r:mutbuf,at:u64,value:u8) -> (u32) effects(write,trap) entry(start)\nblock start(r:mutbuf,at:u64,value:u8)\n  index:usize = int.cast(at) {\"mode\":\"wrap\"}\n  _ = buffer.store(r,index,value)\n  code:u32 = const() {\"value\":0}\n  ret(code)\nend\nfn pv_pack(slot:u64,data:u64) -> (u64) effects(trap) entry(start)\nblock start(slot:u64,data:u64)\n  shift:u64 = const() {\"value\":32}\n  high:u64 = int.shl.checked(slot,shift)\n  value:u64 = bit.or(high,data)\n  ret(value)\nend\n"

def function(raw,name):
    matches=re.findall(r'^fn '+re.escape(name)+r'\(.*?^end(?:\n|$)',raw,re.M|re.S)
    assert len(matches)==1,(name,len(matches))
    return matches[0]

def adapt(body,name):
    body=body.replace('effects(privilege,atomic,read,write,trap)','effects(read,write,trap)')
    body=re.sub(r'\b([A-Za-z_]+_q):u64',r'\1:readbuf',body)
    body=re.sub(r'\b([A-Za-z_]+_r):u64',r'\1:mutbuf',body)
    body=body.replace('exec_','pv_').replace('"function":"request_at"','"function":"pv_read"').replace('"function":"put"','"function":"pv_put"')
    for old,new in ((4928,128),(9024,4224),(6295552,1073750016),(6299456,1073753920),
                    (6299584,1073754048),(4194368,1073741888)):
        body=body.replace('{"value":'+str(old)+'}','{"value":'+str(new)+'}')
    if name=='exec_user_span':
        body=body.replace('{"value":1073750016}','{"value":6295552}')
    # Two helpers would have seven machine words after converting scalar roots
    # to borrowed views. Pack only their bounded slot/data offsets into one word.
    if name in ('exec_stack_argv','exec_stack_vector_copy'):
        old='start_q:readbuf,start_r:mutbuf,start_vector:u64,start_slot:u64,start_data:u64'
        assert body.count(old)==2
        declaration,rest=body.split('\n',1)
        declaration=declaration.replace(old,'q0:readbuf,r0:mutbuf,vector0:u64,packed0:u64')
        assert rest.startswith('block start('+old+')\n')
        rest=rest.replace('block start('+old+')\n','block body('+old+')\n',1)
        entry='''block start(q0:readbuf,r0:mutbuf,vector0:u64,packed0:u64)
  packed_shift:u64 = const() {"value":32}
  packed_mask:u64 = const() {"value":4294967295}
  unpacked_slot:u64 = int.shr.checked(packed0,packed_shift)
  unpacked_data:u64 = bit.and(packed0,packed_mask)
  jump body(q0,r0,vector0,unpacked_slot,unpacked_data)
'''
        body=declaration+'\n'+entry+rest
    pattern=r'^(  ([A-Za-z_0-9]+):u64 = )call\(([^)]*)\) (\{"function":"pv_stack_(?:argv|vector_copy)"\})$'
    def packed(match):
        args=match.group(3).split(',');assert len(args)==5
        name=match.group(2)+'_packed'
        before='  '+name+':u64 = call('+','.join(args[3:])+') {"function":"pv_pack"}\n'
        return before+match.group(1)+'call('+','.join(args[:3]+[name])+') '+match.group(4)
    return re.sub(pattern,packed,body,flags=re.M)

def render():
    raw=ORIGINAL.read_bytes()
    git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    assert git_blob==ORIGINAL_GIT_BLOB,'Retained vector owner changed'
    main=re.sub(r'\bentry\b(?!\()', 'entry_value', MAIN)
    main=re.sub(r'\bbytes\b', 'string_bytes', main)
    source=main+''.join(adapt(function(raw.decode(),name),name) for name in NAMES)+HELPERS
    assert 'x86.' not in source and 'atomic' not in source and 'borrow.address' not in source
    assert source.count('exports(')==1 and 'native_disk_init_production_exec_vectors_v1' in source
    return source.encode()

def check():
    raw=render();assert SOURCE.read_bytes()==raw,'Generated ordinary vector owner differs'
    return dict(original_git_blob=ORIGINAL_GIT_BLOB,original_sha256=hashlib.sha256(ORIGINAL.read_bytes()).hexdigest(),
        source_sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw),retained_functions=list(NAMES),
        adaptations=['borrowed immutable input and mutable private output','byte-buffer transport',
            'default stack and PHDR addresses','packed private slot/data for six-word calling convention'],
        input_bytes=4152,output_bytes=4224,stack_offset=128,stack_bytes=4096,
        input_user_window=[0x600000,0x601000],output_stack=[0x40002000,0x40003000],
        native_imports=0,privileged_instructions=0,live_publication=False,default_runtime_adopted=False)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--write',action='store_true');args=p.parse_args()
    if args.write:
        assert not SOURCE.exists(),'Do not overwrite an existing source'
        SOURCE.write_bytes(render())
    print(json.dumps(check(),sort_keys=True))
if __name__=='__main__':main()
