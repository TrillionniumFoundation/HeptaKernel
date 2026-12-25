#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original widen_string ordinary single caller buffer; typed memmove reuse."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_printf_string_values_native_v1 as string
import linux_num_to_str_native_v1 as decimal
import linux_string_native_v1 as strings
import argparse,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_widen_values_v1.hepta'
def cbuild(d):
    string.cbuild(d);p=d/'original.c';p.write_text(p.read_text()+'''\nuint64_t widen_value_wrap(char *out,uint64_t cap,uint64_t start,int count,uint64_t raw){struct printf_spec p={.flags=raw&255,.base=(raw>>8)&255,.precision=(short)(raw>>16),.field_width=(int)(raw>>32)};return widen_string(out+start+count,count,out+cap,p)-out;}\n''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'widen{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));f=lib.widen_value_wrap;f.argtypes=[P,U,U,C.c_int,U];f.restype=U;refs.append(f);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();pins=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v4.json').read_text())['selected_modules'];p=next(r for r in pins if r['module']=='linux_string_move_v1');raw=(ROOT/'src/linux_string_move_v1.hepta').read_bytes();needle=b'd_forward:bool = compare.le(d_destination,d_source)';assert raw.count(needle)==1;rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(p,source=raw)];f,g=build_graph(comp,rows,d,3,1,{'linux_string_move_v1':raw.replace(needle,b'd_forward:bool = compare.ge(d_destination,d_source)')} if wrong else None);return f['native_linux_printf_widen_string_values_v1'],g
def model(old,start,n,width,left):
    size=len(old);out=bytearray(old);current=start+n;spaces=max(0,width-n);total=current+spaces
    if not spaces:return total,old
    if left:
        if current<size:out[current:min(size,total)]=b' '*min(spaces,size-current)
    elif start<size:
        avail=size-start;copy=min(n,max(0,avail-spaces));fill=min(spaces,avail)
        if copy:out[start+spaces:start+spaces+copy]=old[start:start+copy]
        out[start:start+fill]=b' '*fill
    return total,bytes(out)
def corpus():
    rng=random.Random(24122513)
    for cap in range(33):
        old=rng.randbytes(cap)
        for start in (0,1,cap//2,cap,cap+1):
            for n in (0,1,3,7,cap,cap+1):
                for i,width in enumerate((-1,0,1,3,8,cap+1,cap+4)):
                    yield old,start,n,width,2 if i%2 else 0,True,0
    for i in range(1200):
        cap=rng.randrange(128);yield rng.randbytes(cap),rng.randrange(cap+8),rng.randrange(cap+8),rng.randrange(-2,cap+32),rng.randrange(256),bool(i&1),i%8
    for cap in (0,64,65536):
        for width in (-65536,65536):
            for flags in (0,2):yield b'\x91'*cap,0,7,width,flags,True,0

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    n=clip=left=move=unchanged=invalid=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c);f,g=hbuild(comp,h)
        for old,start,count,width,flags,end,pad in corpus():
            cap=len(old);want,after=model(old,start,count,width,bool(flags&2));packed=string.spec(flags,-1,width);b=WriteGuard(old,end,pad);backing=max(cap,want,start+count)
            try:
                got=f(b.base if cap==0 else b.pointer,cap,start,count,packed);assert got==want,(cap,start,count,width,flags,got,want);b.check(after)
                for r in refs:
                    tail=b'\x92'*(backing-cap);z=WriteGuard(old+tail,not end,pad)
                    try:assert r(z.pointer,cap,start,count,packed)==want;z.check(after+tail)
                    finally:z.close()
                n+=1;clip+=want>cap;left+=bool(flags&2);move+=not(flags&2) and width>count and count>0 and start+width-count<cap;unchanged+=after==old;stream.update(struct.pack('<Q',got)+after)
            finally:b.close()
        b=WriteGuard(b'\x91'*8,True)
        try:
            for start,count,width,cap in ((65537,0,0,8),(0,65537,0,8),(65536,1,0,8),(1,0,65536,8),(0,1,-65537,8),(0,1,65537,8),(0,1,0,65537),(MASK,0,0,8)):
                assert f(b.base,cap,start,count,string.spec(0,0,width))==INVALID;b.check(b.data);invalid+=1
        finally:b.close()
        m=d/'m';m.mkdir();mf,mr=hbuild(comp,m,True);b=WriteGuard(b'abcdef\x91\x91',True)
        try:assert mf(b.pointer,8,0,5,string.spec(0,0,7))==7;b.check(b'  ababa\x91')
        finally:b.close()
        assert g['modules'][0]['object_sha256']==mr['modules'][0]['object_sha256']
    report=dict(status='PASS',scope='ordinary single caller-owned mutbuf original widen_string field padding only, no real pointers/kernel state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',source_sha256=sha(SRC.read_bytes()),compiler_sha256=COMPILER_SHA,original_locks={'lib/vsprintf.c':dict(sha256=decimal.VSPRINTF_SHA,git_blob=decimal.VSPRINTF_BLOB),'lib/string.c':dict(sha256=strings.ORIGINAL_SHA,git_blob=strings.ORIGINAL_BLOB)},original_builds=creport,original_tu_sha256=csha,valid_rows=n,original_C_comparisons=3*n,clipped_rows=clip,left_flag_rows=left,actual_move_model_rows=move,unchanged_rows=unchanged,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_overlap_direction_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(n,3*n,clip,left,move,unchanged,invalid)
if __name__=='__main__':main()
