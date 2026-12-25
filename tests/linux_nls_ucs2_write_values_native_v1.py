#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original ordinary UCS2 disjoint copy/concat/pad header profiles."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_ucs2_upper_generate_v1 as locked
import argparse,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_nls_ucs2_write_values_v1.hepta';OPS=('unistrcpy','unistrncpy','unistrncpy_le','unistrcat','unistrncat')
def pack(v):return struct.pack('<'+'H'*len(v),*v)
def cbuild(d,head):
    a=head.index('static inline wchar_t *UniStrcat(');b=head.index('#ifndef UNIUPR_NOUPPER',a);body=head[a:b];p=d/'ref.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#define wchar_t linux_wchar_t
typedef uint16_t wchar_t;
#define __le16_to_cpu(x) ((uint16_t)(x))
'''+body+'''
int unistrcpy(wchar_t *a,const wchar_t *b){return UniStrcpy(a,b)==a;}
int unistrncpy(wchar_t *a,const wchar_t *b,size_t n){return UniStrncpy(a,b,n)==a;}
int unistrncpy_le(wchar_t *a,const wchar_t *b,size_t n){return UniStrncpy_le(a,b,n)==a;}
int unistrcat(wchar_t *a,const wchar_t *b){return UniStrcat(a,b)==a;}
int unistrncat(wchar_t *a,const wchar_t *b,size_t n){return UniStrncat(a,b,n)==a;}
''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'ref{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));fns={}
        for op in OPS:f=getattr(lib,op);f.argtypes=[P,P]+([U] if op in ('unistrncpy','unistrncpy_le','unistrncat') else []);f.restype=C.c_int;fns[op]=f
        refs.append(fns);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    pins=json.loads((ROOT/'compatibility/native-linux-ucs2-string-v1-linux-source-lock.json').read_text())['native_modules'];source=SRC.read_bytes();rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins];provider=(ROOT/'src/linux_unaligned_fixed_v1.hepta').read_bytes();needle=b'l_ord:u64 = select(l_big,l_reverse,l_i)';assert provider.count(needle)==1
    f,g=build_graph(comp,rows,d,32,13,{'linux_unaligned_fixed_v1':provider.replace(needle,b'l_ord:u64 = select(l_big,l_i,l_reverse)')} if wrong else None);return {op:f['native_linux_ucs2_'+op+'_values_v1'] for op in OPS},g

def model(op,old,src,n):
    s=src if n is None else src[:n];s=s[:s.index(0)] if 0 in s else s
    out=old.copy();start=old.index(0) if op in ('unistrcat','unistrncat') else 0
    data=s+[0]*(n-len(s)) if op in ('unistrncpy','unistrncpy_le') else s+[0]
    if start+len(data)>len(old):return None
    out[start:start+len(data)]=data;return out

def corpus():
    rng=random.Random(24122518);sources=([0],[1,0],[1,2,0],[0xffff,0],[0xd800,0xdc00,0],[1,2,3],[1,0,0xffff],[])
    for cap in range(33):
        for prefix in (0,1,cap//2,max(0,cap-1)):
            a=[0x9191]*cap
            if prefix<cap:a[prefix]=0
            for src in sources:
                for op in OPS:
                    vals=(None,) if op in ('unistrcpy','unistrcat') else (0,1,2,3,5,len(src))
                    for n in vals:
                        if op in ('unistrcat','unistrncat') and 0 not in a:continue
                        if n is None and 0 not in src:continue
                        if n is not None and n>len(src) and 0 not in src:continue
                        want=model(op,a,src,n)
                        if want is not None:yield op,a,src,n,want,True,0
    for i in range(1500):
        src=[rng.randrange(1,65536) for _ in range(i%25)]+[0];out=[rng.randrange(1,65536) for _ in range(32)];out[i%16]=0;op=OPS[i%5];n=None if op in ('unistrcpy','unistrcat') else rng.randrange(0,32);want=model(op,out,src,n)
        if want is not None:yield op,out,src,n,want,bool(i&1),0
    for op in OPS:
        src=[i+1 for i in range(32766)]+[0];old=[0]+[0x9191]*32767;n=None if op in ('unistrcat','unistrcpy') else 32767;want=model(op,old,src,n);assert want is not None;yield op,old,src,n,want,True,0

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);args=p.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;raw=locked.original();counts={op:0 for op in OPS};stream=hashlib.sha256();zero_input=exact_no_nul=pad=invalid=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c,raw['nls_ucs2_utils.h']);f,g=hbuild(comp,h)
        for op,old,src,n,want,end,pad0 in corpus():
            a=WriteGuard(pack(old),end,pad0);b=Guard(pack(src),not end,pad0);assert a.pointer%2==0 and b.pointer%2==0;ptr=b.base if n==0 else b.pointer;out=a.base if n==0 and op in ('unistrncpy','unistrncpy_le') else a.pointer
            try:
                got=f[op](out,len(a.data),ptr,len(b.data),*([n] if n is not None else []));assert got==0,(op,len(old),src[:16],n,got);a.check(pack(want))
                for r in refs:
                    z=WriteGuard(pack(old),end,pad0)
                    try:assert r[op](z.base if n==0 and op in ('unistrncpy','unistrncpy_le') else z.pointer,ptr,*([n] if n is not None else []))==1;z.check(pack(want))
                    finally:z.close()
                counts[op]+=1;zero_input+=n==0;exact_no_nul+=n is not None and n==len(src) and 0 not in src;pad+=op in ('unistrncpy','unistrncpy_le') and n>0 and 0 in src and src.index(0)<n;stream.update(op.encode()+b'\0'+pack(want))
            finally:a.close();b.close()
        for op,outv,inv,n in (('unistrcpy',[9],[1,0],None),('unistrcpy',[9,9],[1],None),('unistrncpy',[9],[1,2],2),('unistrncpy_le',[9,9],[1],2),('unistrcat',[1,2],[1,0],None),('unistrcat',[0],[1,0],None),('unistrncat',[0],[1,2],3),('unistrncat',[1],[1,0],0)):
            a=WriteGuard(pack(outv),True);b=Guard(pack(inv),True)
            try:assert f[op](a.pointer,len(a.data),b.pointer,len(b.data),*([n] if n is not None else []))==INVALID;a.check(a.data);invalid+=1
            finally:a.close();b.close()
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,True);a=WriteGuard(pack([9,9]),True);b=Guard(pack([0x1234,0]),True)
        try:assert mf['unistrcpy'](a.pointer,4,b.pointer,4)==0;a.check(pack([0x3412,0]))
        finally:a.close();b.close()
        assert g['modules'][0:2]==mr['modules'][0:2]
    report=dict(status='PASS',scope='ordinary pinned x86 LE16 disjoint caller-owned copy/concat/pad header profiles; no filesystem/pointer state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',compiler_sha256=COMPILER_SHA,source_sha256=sha(SRC.read_bytes()),original_locks={p:dict(sha256=s,git_blob=b) for p,(s,b) in locked.LOCK.items()},original_builds=creport,original_tu_sha256=csha,valid_rows_by_profile=counts,original_C_comparisons=3*sum(counts.values()),zero_n_input_noaccess_rows=zero_input,exact_source_extent_without_nul_rows=exact_no_nul,padded_rows=pad,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_shared_endian_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(sum(counts.values()),3*sum(counts.values()),counts,zero_input,exact_no_nul,pad,invalid)
if __name__=='__main__':main()
