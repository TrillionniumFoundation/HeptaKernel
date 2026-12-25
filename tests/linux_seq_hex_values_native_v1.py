#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned seq hex supplied numeric formatting, no real file/kernel state."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_seq_decimal_values_native_v1 as decimal
import linux_hex_native_v1 as hexlib
import argparse,json,hashlib,struct,tempfile,random,re
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_seq_hex_values_v1.hepta'
def cbuild(d):
    decimal.cbuild(d);raw=locked(decimal.BASE/'fs/seq_file.c',*decimal.LOCK['fs/seq_file.c']);hx=locked(hexlib.ORIGINAL,hexlib.ORIGINAL_SHA,hexlib.ORIGINAL_BLOB)
    table=re.search(r'^const char hex_asc\[\] = "[^"]+";',hx,re.M).group();a=raw.index('void seq_put_hex_ll(');body=raw[a:raw.index('\n}',a)+2]
    path=d/'original.c';path.write_text(path.read_text()+'\n'+table+'\n'+body+'\n');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'hex{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else []
        run('cc','-shared','-fPIC','-fwrapv','-fno-builtin',opt,*flags,str(path),'-o',str(so));lib=C.CDLL(str(so));f=lib.seq_put_hex_ll;f.argtypes=[C.POINTER(decimal.State),P,U,C.c_uint];f.restype=None;refs.append(f);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(path.read_bytes())
def hbuild(comp,d,wrong=False):
    v=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v3.json').read_text());pins={r['module']:r for r in v['selected_modules']};source=SRC.read_bytes();pn='linux_hex_nibble_pack_v1';rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]
    for n in (pn,'linux_string_cstr_v1'):rows.append(dict(pins[n],source=(ROOT/'src'/(n+'.hepta')).read_bytes()))
    provider=rows[1]['source'];needle=b'lower:u64 = const() {"value":87}';assert provider.count(needle)==1
    f,r=build_graph(comp,rows,d,9,2,{pn:provider.replace(needle,b'lower:u64 = const() {"value":88}')} if wrong else None);return f['native_linux_seq_put_hex_ll_v1'],r
def model(old,count,delimiter,num,width,null):
    size=len(old);out=bytearray(old)
    if not null:
        n=delimiter.index(0)
        if count+n>size or (count+n==size and n!=1):count=size
        else:out[count:count+n]=delimiter[:n];count+=n
    val=format(num,'x');length=max(len(val),width&0xffffffff)
    if count+length>size:return size,bytes(out)
    out[count:count+length]=val.zfill(length).encode();return count+length,bytes(out)
def corpus():
    rng=random.Random(24122506);nums=(0,1,15,16,0xff,0x100,1<<63,MASK);dels=((True,b''),(False,b'\0'),(False,b':\0'),(False,b'ab\0tail'),(False,b'abcdef\0'))
    for size in range(65):
        for count in sorted({0,size//2,max(0,size-1),size}):
            old=rng.randbytes(size)
            for j,num in enumerate(nums):
                null,delimiter=dels[(size+count+j)%len(dels)];width=(0,1,2,16,31,0xffffffff,0x100000000)[(j+count)%7];yield old,count,delimiter,num,width,null,True,0
    for size in range(10):
        for count in range(size+1):
            for null,delimiter in dels:yield b'\x91'*size,count,delimiter,0xf,size//2,null,False,0
    for i in range(1500):
        size=rng.randrange(256);count=rng.randrange(size+1);null=bool(i%5==0);delimiter=rng.randbytes(i%16)+b'\0';yield rng.randbytes(size),count,delimiter,rng.getrandbits(64),rng.randrange(64),null,bool(i&1),i%8
    for w in (0,1,65532,65535,65536,65537):yield b'\x91'*65536,0,b':\0',MASK,w,False,True,0
    yield b"\x91"*4,3,b":\0",0xa,0,False,True,0
    yield b"\x91"*4,2,b"ab\0",0xa,0,False,True,0
    for k in range(16):
        for v in (1<<(4*k),(1<<(4*k))-1):yield b'\x91'*16,0,b'',v,0,True,True,0

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    count=full=partial=exact=noaccess=invalid=single_exact=multi_exact=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);cd=d/'c';cd.mkdir();gd=d/'g';gd.mkdir();refs,creport,csha=cbuild(cd);f,hreport=hbuild(comp,gd)
        for old,used,delimiter,num,width,null,end,pad in corpus():
            rc,want=model(old,used,delimiter,num,width,null);g=Guard(delimiter,end,pad);b=WriteGuard(old,not end,pad);ptr=g.base if null else g.pointer
            try:
                got=f(b.pointer,len(old),ptr,len(delimiter),num,decimal.config(used,width,null));assert got==rc,(len(old),used,num,width,got,rc);b.check(want)
                for r in refs:
                    z=WriteGuard(old,not end,pad)
                    try:s=decimal.State(z.pointer,len(old),0,used);r(C.byref(s),None if null else ptr,num,width&0xffffffff);assert s.count==rc;z.check(want)
                    finally:z.close()
                count+=1;full+=rc==len(old);partial+=rc==len(old) and want!=old;noaccess+=null;stream.update(struct.pack('<Q',got)+want)
                if null and len(old)==used+max(len(format(num,'x')),width&0xffffffff):exact+=1
                if not null and used+delimiter.index(0)==len(old):
                    n=delimiter.index(0)
                    if n==1:assert want[used:]==delimiter[:1];single_exact+=1
                    if n>1:assert want==old;multi_exact+=1
            finally:g.close();b.close()
        for size,used,delimiter,null in ((0,1,b'',True),(8,9,b'',True),(65537,0,b'',True),(8,0,b'ab',False)):
            g=Guard(delimiter,True);b=WriteGuard(b'\x91'*size,True)
            try:assert f(b.pointer,size,g.base if null else g.pointer,len(delimiter),0xa,decimal.config(used,0,null))==INVALID;b.check(b'\x91'*size);invalid+=1
            finally:g.close();b.close()
        md=d/'wrong';md.mkdir();mf,mreport=hbuild(comp,md,True);g=Guard(b':\0',True);b=WriteGuard(b'\x91'*8,True)
        try:assert mf(b.pointer,8,g.pointer,2,0xa,decimal.config(0,0,False))==2;b.check(b':b'+b'\x91'*6)
        finally:g.close();b.close()
        good={r['module']:r['object_sha256'] for r in hreport['modules']};bad={r['module']:r['object_sha256'] for r in mreport['modules']};assert [n for n in good if good[n]!=bad[n]]==['linux_hex_nibble_pack_v1']
    report=dict(status='PASS',scope='ordinary supplied numeric hex formatting and delimiter; no actual seq_file/proc/file/kernel state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',original_locks={**{p:dict(sha256=s,git_blob=b) for p,(s,b) in decimal.LOCK.items()},'lib/hexdump.c':dict(sha256=hexlib.ORIGINAL_SHA,git_blob=hexlib.ORIGINAL_BLOB)},source_sha256=sha(SRC.read_bytes()),compiler_sha256=COMPILER_SHA,original_builds=creport,original_tu_sha256=csha,valid_rows=count,original_c_comparisons=3*count,count_at_size_rows=full,count_at_size_output_changed=partial,exact_fill_null_delimiter=exact,single_delimiter_exact_fill_rows=single_exact,multi_delimiter_exact_fill_refusal_rows=multi_exact,no_delimiter_access_rows=noaccess,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=hreport,compiled_wrong_shared_hex_negative=dict(linked_sha256=mreport['linked_sha256'],other_objects_unchanged=2),production_symbols_replaced=0,full_linux='HOLD')
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print({k:report[k] for k in ('valid_rows','original_c_comparisons','count_at_size_rows','exact_fill_null_delimiter','no_delimiter_access_rows')})
if __name__=='__main__':main()
