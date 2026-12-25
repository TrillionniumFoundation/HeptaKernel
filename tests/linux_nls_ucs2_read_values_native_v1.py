#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original read-only UCS2 utility header profiles, ordinary supplied LE16 bytes."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_ucs2_upper_generate_v1 as locked
import argparse,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_nls_ucs2_read_values_v1.hepta';OPS=('unistrlen','unistrnlen','unistrchr','unistrcmp','unistrncmp','unistrncmp_le','unistrstr')
def pack(v):return struct.pack('<'+'H'*len(v),*v)
def cbuild(d,head):
    a=head.index('static inline wchar_t *UniStrcat(');b=head.index('#ifndef UNIUPR_NOUPPER',a);body=head[a:b];p=d/'ref.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#define wchar_t linux_wchar_t
typedef uint16_t wchar_t;
#define __le16_to_cpu(x) ((uint16_t)(x))
'''+body+'''
uint64_t unistrlen(const wchar_t *p){return UniStrlen(p);}
uint64_t unistrnlen(const wchar_t *p,int n){return UniStrnlen(p,n);}
uint64_t unistrchr(const wchar_t *p,wchar_t c){wchar_t *q=UniStrchr(p,c);return q?(uint64_t)(q-p):UINT64_MAX;}
int64_t unistrcmp(const wchar_t *a,const wchar_t *b){return UniStrcmp(a,b);}
int64_t unistrncmp(const wchar_t *a,const wchar_t *b,size_t n){return UniStrncmp(a,b,n);}
int64_t unistrncmp_le(const wchar_t *a,const wchar_t *b,size_t n){return UniStrncmp_le(a,b,n);}
uint64_t unistrstr(const wchar_t *a,const wchar_t *b){wchar_t *q=UniStrstr(a,b);return q?(uint64_t)(q-a):UINT64_MAX;}
''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'ref{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));fns={}
        for op in OPS:
            f=getattr(lib,op);f.argtypes=[P] if op=='unistrlen' else [P,C.c_int] if op=='unistrnlen' else [P,C.c_uint16] if op=='unistrchr' else [P,P] if op in ('unistrcmp','unistrstr') else [P,P,U];f.restype=U;fns[op]=f
        refs.append(fns);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    pins=json.loads((ROOT/'compatibility/native-linux-ucs2-string-v1-linux-source-lock.json').read_text())['native_modules'];source=SRC.read_bytes();rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins];provider=(ROOT/'src/linux_unaligned_fixed_v1.hepta').read_bytes();needle=b'l_ord:u64 = select(l_big,l_reverse,l_i)';assert provider.count(needle)==1
    f,g=build_graph(comp,rows,d,34,15,{'linux_unaligned_fixed_v1':provider.replace(needle,b'l_ord:u64 = select(l_big,l_i,l_reverse)')} if wrong else None);return {op:f['native_linux_ucs2_'+op+'_values_v1'] for op in OPS},g

def until_zero(xs):return xs[:xs.index(0)] if 0 in xs else xs

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);args=p.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;raw=locked.original();rng=random.Random(24122517);counts={n:0 for n in OPS};stream=hashlib.sha256();invalid=nonpos=early=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c,raw['nls_ucs2_utils.h']);f,g=hbuild(comp,h)
        def note(op,got):counts[op]+=1;stream.update(op.encode()+b'\0'+struct.pack('<Q',got&MASK))
        def one(op,xs,n=None):
            nonlocal nonpos
            z=Guard(pack(xs),True);assert z.pointer%2==0
            try:
                if op=='unistrlen':want=len(until_zero(xs));a=(z.pointer,len(z.data));b=(z.pointer,)
                elif op=='unistrnlen':
                    want=min(len(until_zero(xs)),max(1,C.c_int(n).value));nonpos+=C.c_int(n).value<=0 and want==1;a=(z.pointer,len(z.data),n&MASK);b=(z.pointer,C.c_int(n).value)
                else:
                    code=n&65535;cut=until_zero(xs)+([0] if 0 in xs else []);want=cut.index(code) if code in cut else MASK;a=(z.pointer,len(z.data),n&MASK);b=(z.pointer,code)
                got=f[op](*a);assert got==want,(op,xs[:20],n,got,want)
                for ref in refs:assert ref[op](*b)==want
                note(op,got)
            finally:z.close()
        def pair(op,xs,ys,n=None):
            nonlocal early
            a=Guard(pack(xs),True);b=Guard(pack(ys),True);assert a.pointer%2==0 and b.pointer%2==0
            try:
                if op=='unistrstr':
                    x=until_zero(xs);y=until_zero(ys);want=next((i for i in range(len(x)+1) if x[i:i+len(y)]==y),MASK);ha=(a.pointer,len(a.data),b.pointer,len(b.data));ca=(a.pointer,b.pointer)
                else:
                    count=len(xs)+len(ys)+1 if n is None else n;want=0
                    for i,(x,y) in enumerate(zip(xs,ys)):
                        if i>=count:break
                        if x!=y:want=(x-y)&MASK;break
                        if not x:break
                    ha=(a.base if count==0 else a.pointer,len(a.data),b.base if count==0 else b.pointer,len(b.data));ca=(ha[0],ha[2])
                    if n is not None:ha+=(n,);ca+=(n,);early+=count>min(len(xs),len(ys)) and want!=0
                got=f[op](*ha);assert got==want,(op,xs[:12],ys[:12],n,got,want)
                for ref in refs:assert ref[op](*ca)==want
                note(op,got)
            finally:a.close();b.close()
        samples=([0],[1,0],[0xffff,0],[1,2,0],[1,2,1,2,3,0],[0xd800,0xdc00,0],[1,0,2],[0,0xffff])
        for xs in samples:
            one('unistrlen',xs)
            for n in (-2147483648,-1,0,1,2,5,65536):one('unistrnlen',xs,n)
            for target in (0,1,2,0xffff,0xd800,0x10001):one('unistrchr',xs,target)
            for ys in samples:
                pair('unistrcmp',xs,ys);pair('unistrstr',xs,ys)
                for n in (0,1,2,3,8):
                    pair('unistrncmp',xs,ys,n);pair('unistrncmp_le',xs,ys,n)
        for x in range(65536):
            # One actual code unit comparison edge per possible value; original difference, not sign only.
            y=(x+0x1234)&65535;pair('unistrncmp',[x],[y],65536)
        for i in range(2000):
            x=[rng.randrange(1,65536) for _ in range(i%16)]+[0];y=x[:i%len(x)]+[0] if i%2 else [rng.randrange(1,65536) for _ in range(i%9)]+[0];one('unistrnlen',x,rng.randrange(-2,20));one('unistrchr',x,rng.choice(x));pair('unistrstr',x,y);pair('unistrcmp',x,y);pair('unistrncmp_le',x,y,rng.randrange(0,20))
        dead=Guard(b'',True);a=Guard(pack([1]),True);b=Guard(pack([1,2]),True)
        try:
            for op,args2 in (('unistrlen',(dead.base,0)),('unistrnlen',(dead.base,0,0)),('unistrchr',(a.pointer,2,9)),('unistrcmp',(a.pointer,2,b.pointer,4)),('unistrncmp',(a.pointer,2,b.pointer,4,2)),('unistrncmp_le',(a.pointer,2,b.pointer,4,2)),('unistrstr',(a.pointer,2,b.pointer,4))):assert f[op](*args2)==INVALID;invalid+=1
        finally:dead.close();a.close();b.close()
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,True);a=Guard(pack([0x1234,0]),True)
        try:assert mf['unistrchr'](a.pointer,4,0x1234)==MASK;assert mf['unistrchr'](a.pointer,4,0x3412)==0
        finally:a.close()
        assert g['modules'][0:2]==mr['modules'][0:2]
    report=dict(status='PASS',scope='ordinary supplied fixed x86 LE16 read-only original UCS2 header profiles, no real pointer/filesystem or state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',compiler_sha256=COMPILER_SHA,source_sha256=sha(SRC.read_bytes()),original_locks={p:dict(sha256=s,git_blob=b) for p,(s,b) in locked.LOCK.items()},original_builds=creport,original_tu_sha256=csha,valid_rows_by_profile=counts,original_C_comparisons=3*sum(counts.values()),original_nonpositive_nstrnlen_returns_one_rows=nonpos,early_mismatch_large_count_rows=early,adapter_noaccess_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_shared_endian_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(sum(counts.values()),3*sum(counts.values()),counts,nonpos,early,invalid)
if __name__=='__main__':main()
