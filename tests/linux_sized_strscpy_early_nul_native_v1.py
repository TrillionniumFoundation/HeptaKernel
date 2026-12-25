#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent caller-owned scalar strscpy and strscpy_pad early-NUL profile."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard,ORIGINAL_SHA,ORIGINAL_BLOB
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_sized_strscpy_native_v1 import build_c,E2BIG
from linux_strnlen_early_nul_native_v1 import REV,KUNIT_BLOB,KUNIT_SHA
import argparse,json,hashlib,struct,tempfile,random,shutil,os,re
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_sized_strscpy_early_nul_v1.hepta';HEADER_SHA='4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5';HEADER_BLOB='5702daca4326b7ebbfcecf6a84f710fe75ef8542'
def original(linux):
    header=run('git','-C',str(linux),'show',REV+':include/linux/string.h');assert sha(header)==HEADER_SHA and hashlib.sha1(b'blob '+str(len(header)).encode()+b'\0'+header).hexdigest()==HEADER_BLOB
    h=header.decode();a=h.index('#define sized_strscpy_pad(');b=h.index('\n})',a)+3;macro=h[a:b]+'\n'
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB
    t=raw.decode();a=t.index('static void strscpy_check(');b=t.index('\n}',t.index('static void string_test_strscpy(',a))+2;return macro,t[a:b]+'\n'
def cbuild(d,macro):
    base=d/'base';base.mkdir();_,_,basesha=build_c(base);raw=(base/'original.c').read_text();p=d/'ref.c';p.write_text(raw+'\n#include <string.h>\n'+macro+'\nssize_t original_pad(char *o,const char *i,size_t n){return sized_strscpy_pad(o,i,n);}\n')
    refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin','-fno-strict-aliasing',opt,'-DCONFIG_KMSAN=1',*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));f=lib.linux_original_sized_strscpy;g=lib.original_pad
        for fn in (f,g):fn.argtypes=[P,P,C.c_size_t];fn.restype=C.c_ssize_t
        refs.append((f,g));reports.append(dict(opt=opt,ubsan=ubsan,scalar_only=True,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes()),basesha
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pin=next(r for r in inv['selected_modules'] if r['module']=='linux_sized_strscpy_v1');nl=json.loads((ROOT/'compatibility/native-linux-strnlen-early-nul-v1-linux-source-lock.json').read_text())['native_modules'][0]
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(pin,source=(ROOT/'src'/(pin['module']+'.hepta')).read_bytes()),dict(nl,source=(ROOT/'src'/(nl['module']+'.hepta')).read_bytes())]
    needle=b'clear_end:u64 = select(qp,qn,end)';assert source.count(needle)==1
    f,g=build_graph(comp,rows,d,5,1,{SRC.stem:source.replace(needle,b'clear_end:u64 = select(qp,end,qn)')} if wrong else None)
    return [f['native_linux_sized_strscpy_scalar_early_nul_v1'],f['native_linux_sized_strscpy_pad_scalar_early_nul_v1']],f['native_linux_sized_strscpy_scalar_v1'],g
def model(data,old,n,pad):
    if n==0 or n>0x7fffffff:return E2BIG,old
    if n>65536 or n>len(old):return INVALID,old
    z=data[:n].find(b'\0')
    if z<0:
        if n>len(data):return INVALID,old
        return E2BIG,data[:n-1]+b'\0'+old[n:]
    end=n if pad else z+1
    return z,data[:z]+b'\0'*(end-z)+old[end:]
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    macro,ex=original(a.linux);counts={name:dict(kunit_shape=0,kunit_old_gap=0,additional_valid=0,additional_old_gap=0,adapter_invalid=0) for name in ('scalar','pad')};stream=hashlib.sha256();gaps=hashlib.sha256();witness={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha,basesha=cbuild(c,macro);f,old,g=hbuild(comp,h)
        def row(pad,data,n,capacity,kunit=False,name=None,expected=None):
            op='pad' if pad else 'scalar';init=b'z'*capacity;rc,want=model(data,init,n,pad);rawrc,rawwant=model(data,init,n,False);before_ref=INVALID if rawrc!=E2BIG and n>len(data) else rawrc
            if rawrc==E2BIG and n and n<=0x7fffffff and n>len(data):before_ref=INVALID
            if before_ref==INVALID:before_want=init
            else:before_want=rawwant
            # Conservative old ABI requires both full count views after size-error precedence.
            a0=Guard(data,True);b=WriteGuard(init,True);ob=WriteGuard(init,True);pi=a0.pointer if data and n and n<=0x7fffffff else a0.base;po=b.pointer if capacity and n and n<=0x7fffffff else b.base;optr=ob.pointer if capacity and n and n<=0x7fffffff else ob.base
            try:
                got=f[pad](po,capacity,pi,len(data),n);before=old(optr,capacity,pi,len(data),n);assert got==rc and before==before_ref,(op,data[:16],n,capacity,got,rc,before,before_ref);b.check(want);ob.check(before_want);z=counts[op]
                if rc==INVALID:z['adapter_invalid']+=1;return
                if expected is not None:assert expected==rc
                original=[]
                for pair in refs:
                    cb=WriteGuard(init,True)
                    try:
                        optr2=cb.pointer if capacity and n and n<=0x7fffffff else cb.base;original.append(pair[pad](optr2,pi,n)&MASK);assert original[-1]==rc;cb.check(want)
                    finally:cb.close()
                z['kunit_shape' if kunit else 'additional_valid']+=1
                if before==INVALID:z['kunit_old_gap' if kunit else 'additional_old_gap']+=1;gaps.update(op.encode()+struct.pack('<QQQQQ',len(data),capacity,n,before,got))
                if name:witness[name]=dict(source_hex=data.hex(),actual_source_view=len(data),destination_view=capacity,count=n,original_C=original,old_checked=before,new=got,new_output_hex=want.hex(),old_output_hex=before_want.hex())
                stream.update(op.encode()+struct.pack('<QQQQQ',len(data),capacity,n,before,got)+want)
            finally:a0.close();b.close();ob.close()
        # Exact upstream 16 table rows for padded macro, plus 9 scalar return rows.
        for text,n,expected in [('a',0,E2BIG),('',0,E2BIG),('a',1,E2BIG),('',1,0),('ab',2,E2BIG),('a',2,1),('',2,0),('abc',3,E2BIG),('ab',3,2),('a',3,1),('',3,0),('abcd',4,E2BIG),('abc',4,3),('ab',4,2),('a',4,1),('',4,0)]:
            row(1,text.encode()+b'\0',n,6,True,'KUnit_empty_pad' if text=='' and n==2 else None,expected)
        for text,n,expected in [('',8,0),('',3,0),('',1,0),('',0,E2BIG),('Fixed',8,5),('Fixed',3,E2BIG),('Fixed',1,E2BIG),('Fixed',0,E2BIG),('This is too long',8,E2BIG)]:row(0,text.encode()+b'\0',n,8,True,None,expected)
        for pad in (0,1):
            for x in range(256):
                for data in (bytes([x]),bytes([x,0]),b'a\0'+bytes([x])):
                    for n in (0,1,2,3,4):row(pad,data,n,8)
            rng=random.Random(24122581)
            for i in range(1000):
                data=rng.randbytes(i%128)+b'\0'+rng.randbytes(i%11);n=rng.randrange(0,150);row(pad,data,n,n+3)
            for data,n,capacity in ((b'',1,1),(b'a',2,2),(b'\0',2,1),(b'\0',65536,65536),(b'a'*65536,65536,65536),(b'a'*65535,65536,65536),(b'\0',65537,65537),(b'',0,0),(b'',0x80000000,0)):
                row(pad,data,n,capacity)
        m=d/'wrong';m.mkdir();mf,_,mr=hbuild(comp,m,True);a0=Guard(b'\0',True);b=WriteGuard(b'zz',True)
        try:assert mf[1](b.pointer,2,a0.pointer,1,2)==0;b.check(b'\0z')
        finally:a0.close();b.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    total=sum(x['kunit_shape']+x['additional_valid'] for x in counts.values());report=dict(status='PASS',scope='separate ordinary scalar sized_strscpy and exact sized_strscpy_pad macro profile; no actual kernel KMSAN or aligned word/DCACHE, no stock KUnit',linux_revision=REV,original_source_sha256=ORIGINAL_SHA,original_git_blob=ORIGINAL_BLOB,original_header_sha256=HEADER_SHA,original_header_git_blob=HEADER_BLOB,original_macro_sha256=sha(macro.encode()),original_kunit_source_sha256=KUNIT_SHA,original_kunit_git_blob=KUNIT_BLOB,original_kunit_excerpt_sha256=sha(ex.encode()),original_tu_sha256=csha,original_base_tu_sha256=basesha,compiler_sha256=COMPILER_SHA,graph=g,original_builds=creport,counts=counts,valid_rows=total,original_C_comparisons=3*total,witness=witness,result_stream_sha256=stream.hexdigest(),old_extent_gap_stream_sha256=gaps.hexdigest(),compiled_wrong_pad_negative=mr['linked_sha256'],temporary_allocated_bytes=allocated,old_abi_unchanged=True,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,total,witness,allocated)
if __name__=='__main__':main()
