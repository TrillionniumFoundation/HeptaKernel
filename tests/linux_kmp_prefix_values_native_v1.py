#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied literal prefix table; no find callback or actual textsearch state."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE
from linux_ordinary_graph_builder_v3 import build_graph
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random,itertools
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_kmp_prefix_values_v1.hepta'
REF=ROOT/'tests/linux_reference/kmp_prefix_values_locked'
KMP_BLOB='29466c1803c91b94a8953fe3137ceab1b645a986';KMP_SHA='a94fb7baa407b5bbb763de0c63724ff8161d73773452ea47c295748fe0ce315a'
HEADER_BLOB='4933777404d618e0b980aef55e7444ee168a214b';HEADER_SHA='64dd72df886eca3a47b310c789ed6c320ede226f86ce739dbee0c9414bce59c7'
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/ts_kmp.c');h=run('git','-C',str(linux),'show',REV+':include/linux/textsearch.h')
    for b,digest,blob in ((raw,KMP_SHA,KMP_BLOB),(h,HEADER_SHA,HEADER_BLOB)):assert sha(b)==digest and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==blob
    s=raw.decode();a=s.index('static inline void compute_prefix_tbl(');b=s.index('\n}',a)+2;flag=next(l for l in h.decode().splitlines() if l.startswith('#define TS_IGNORECASE'))
    assert flag.split()[2]=='2'
    return s[a:b]+'\n',flag+'\n'
def cbuild(d,body,flag):
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB);shim=d/'linux';shim.mkdir();(shim/'compiler.h').write_text('');(shim/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    p=d/'original.c';p.write_text('#include <stdint.h>\n#include <linux/ctype.h>\ntypedef uint8_t u8;\n'+flag+body+'''
void original(unsigned int *out,const u8 *p,unsigned int len,int flags){compute_prefix_tbl(p,len,out,flags);}
''');refs=[];reports=[]
    for opt,sign,ubsan in (('-O0',True,False),('-O2',False,False),('-O2',True,True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char','-I'+str(d),'-I'+str(BASE/'include'),*flags,str(p),str(TABLE),'-o',str(so));lib=C.CDLL(str(so));f=lib.original;f.argtypes=[P,P,C.c_uint32,C.c_int];f.restype=None;refs.append(f);reports.append(dict(opt=opt,signed_char=sign,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in ('linux_ctype_v1','linux_unaligned_fixed_v1')]
    rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    needle=b'next_a:u64 = int.add.wrap(ak,one_a)';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,39,3,{SRC.stem:src.replace(needle,b'next_a:u64 = int.add.wrap(ak,ak)')} if wrong else None);return f['native_linux_kmp_prefix_values_v1'],g
def upper(x):
    return x-32 if 97<=x<=122 or 223<=x<=255 and x!=247 else x
def model(data,flags):
    # Independent Z-algorithm followed by conversion to proper-border lengths.
    d=bytes(map(upper,data)) if flags==2 else data;n=len(d);z=[0]*n;l=r=0
    for i in range(1,n):
        if i<=r:z[i]=min(r-i+1,z[i-l])
        while i+z[i]<n and d[z[i]]==d[i+z[i]]:z[i]+=1
        if i+z[i]-1>r:l,r=i,i+z[i]-1
    border=[0]*n
    for i in range(1,n):
        for j in range(z[i]-1,-1,-1):
            if border[i+j]:break
            border[i+j]=j+1
    if n<=16:
        assert border==[max((k for k in range(i+1) if d[:k]==d[i-k+1:i+1]),default=0) for i in range(n)]
    return border
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--author-reference',action='store_true');a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    body,flag=original(a.linux)
    if a.author_reference:
        REF.mkdir(parents=True,exist_ok=True);(REF/'compute_prefix_tbl.c').write_text(body);(REF/'TS_IGNORECASE.h').write_text(flag)
    assert (REF/'compute_prefix_tbl.c').read_text()==body and (REF/'TS_IGNORECASE.h').read_text()==flag
    count=invalid=fields=unaligned=0;digest=hashlib.sha256();rng=random.Random(24122639)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=cbuild(c,body,flag);f,g=hbuild(comp,h)
        def row(data,mode,cap=None,seed=0,at_end=True):
            nonlocal count,invalid,fields,unaligned
            if cap is None:cap=4*len(data)+((len(data)%5) if len(data)<16380 else 0)
            old=(struct.pack('<I',seed)+b'\xa5'*max(0,cap-4))[:cap]
            valid=1<=len(data)<=16384 and mode in (0,2) and 4*len(data)<=cap<=65536 and seed==0
            pat=Guard(data,at_end);out=WriteGuard(old,at_end)
            try:
                rc=f(out.pointer if cap else out.base,cap,pat.pointer if data else pat.base,len(data),mode)
                if not valid:assert rc==INVALID;out.check(old);invalid+=1;return
                want=struct.pack('<'+'I'*len(data),*model(data,mode));assert rc==0;out.check(want+old[len(want):]);unaligned+=out.pointer%4!=0
                # Original C requires unsigned int alignment; actual guarded C interval
                # is padded only after logical view, not the native view.
                aligned=((cap+3)//4)*4;oldc=old+b'\x95'*(aligned-cap);wantc=want+oldc[len(want):]
                for ref in refs:
                    z=WriteGuard(oldc,True)
                    try:assert z.pointer%4==0;ref(z.pointer,pat.pointer,len(data),mode);z.check(wantc)
                    finally:z.close()
                count+=1;fields+=len(data);digest.update(want)
            finally:pat.close();out.close()
        for n in range(1,8):
            for a0 in itertools.product(b'aAb',repeat=n):
                for mode in (0,2):row(bytes(a0),mode,at_end=bool(n&1))
        for x in range(256):
            for data in (bytes([x,upper(x),x,upper(x)]),bytes([0,x,0,x])):
                for mode in (0,2):row(data,mode)
        for i in range(1200):
            n=1+i%128;data=rng.randbytes(n) if i%3 else bytes(rng.choice(b'abAB') for _ in range(n))
            for mode in (0,2):row(data,mode,at_end=bool(i&1))
        for data in (b'a'*16384,b'ab'*8192,b'a'*16383+b'b',b'Aa'*8192,rng.randbytes(16384),b'\0'*16384):
            for mode in (0,2):row(data,mode,65536)
        for data,mode,cap,seed in ((b'',0,4,0),(b'a',0,0,0),(b'a',0,3,0),(b'aa',0,7,0),(b'a',1,4,0),(b'a',3,4,0),(b'a',MASK,4,0),(b'a',0,4,1),(b'ab',2,9,0xffffffff),(b'a'*16385,0,65536,0),(b'a',0,65537,0)):
            row(data,mode,cap,seed)
        m=d/'wrong';m.mkdir();mf,mg=hbuild(comp,m,True);pat=Guard(b'aa',True);out=WriteGuard(b'\0'*4+b'X'*4,True)
        try:assert mf(out.pointer,8,pat.pointer,2,0)==0;out.check(b'\0'*8);assert model(b'aa',0)==[0,1]
        finally:pat.close();out.close()
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS',scope='ordinary copied literal KMP prefix table only; 1..16384 pattern; exact 4*n little-endian table within caller output <=65536, prefix[0] caller initialized zero; flags 0/2 only; original compute_prefix_tbl body C and exact TS_IGNORECASE flag, no actual textsearch find/callback/init/allocator/registry/filter/strategy',linux_revision=REV,original_source=dict(path='lib/ts_kmp.c',git_blob=KMP_BLOB,sha256=KMP_SHA,excerpt_sha256=sha(body.encode())),original_flags=dict(path='include/linux/textsearch.h',git_blob=HEADER_BLOB,sha256=HEADER_SHA,excerpt_sha256=sha(flag.encode())),original_TU_sha256=csha,compiler_sha256=COMPILER_SHA,original_C_builds=creport,graph=g,valid_rows=count,original_C_comparisons=3*count,prefix_entries=fields,unaligned_native_output_rows=unaligned,adapter_no_write_refusals=invalid,compiled_wrong_border_increment_negative=mg['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,production_symbols_replaced=0,stock_KUnit='NOT_RUN',full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,fields,unaligned,allocated)
if __name__=='__main__':main()
