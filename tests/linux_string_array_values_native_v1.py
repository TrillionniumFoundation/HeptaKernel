#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Known positive array-size ordinary projections of pinned string.h macros."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard,ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,extract
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_sized_strscpy_native_v1 import locked
from linux_sized_strscpy_early_nul_native_v1 import REV,KUNIT_BLOB,KUNIT_SHA,HEADER_BLOB,HEADER_SHA
from linux_string_helpers_native_v1 import ORIGINAL as HELPERS,ORIGINAL_SHA as HELPERS_SHA,ORIGINAL_BLOB as HELPERS_BLOB
import argparse,json,hashlib,struct,tempfile,random,shutil,os,subprocess
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_string_array_values_v1.hepta';OPS=('strtomem','strtomem_pad','memtostr','memtostr_pad');SIZES=(1,3,4,7,8,16,17,31)
def original(linux):
    h=run('git','-C',str(linux),'show',REV+':include/linux/string.h');assert sha(h)==HEADER_SHA and hashlib.sha1(b'blob '+str(len(h)).encode()+b'\0'+h).hexdigest()==HEADER_BLOB;t=h.decode();macros=[]
    for op in OPS:
        x=t.index('#define '+op+'(');y=t.index('} while (0)',x)+len('} while (0)');macros.append(t[x:y])
    k=run('git','-C',str(linux),'show',REV+':lib/tests/string_kunit.c');assert sha(k)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(k)).encode()+b'\0'+k).hexdigest()==KUNIT_BLOB;u=k.decode();a=u.index('static void string_test_strtomem(');b=u.index('\n}',u.index('static void string_test_memtostr(',a))+2
    return '\n\n'.join(macros)+'\n',u[a:b]+'\n'
def cbuild(d,macros):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB);helpers=locked(HELPERS,HELPERS_SHA,HELPERS_BLOB);a=helpers.index('void memcpy_and_pad(');b=helpers.index('\n}',a)+2;p=d/'original.c'
    # Host fixture uses concrete known byte arrays. Annotation checks are
    # intentionally not claimed; constant object-size checks remain real.
    pre='''#include <stddef.h>
#define __must_be_byte_array(x) 0
#define __must_be_noncstr(x) 0
#define __must_be_cstr(x) 0
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define min(a,b) ((a)<(b)?(a):(b))
extern void forbidden_constant_size(void) __attribute__((error("original object size contract")));
#define BUILD_BUG_ON(c) do {if(c) forbidden_constant_size();} while(0)
#define strnlen original_strnlen
#define memcpy original_memcpy
#define memset original_memset
#define memcpy_and_pad original_memcpy_and_pad
'''
    functions=[]
    for op in OPS:
        for dn in SIZES:
            for sn in SIZES:
                name=f'{op}_{dn}_{sn}';attr_d=' __attribute__((nonstring))' if op.startswith('strtomem') else '';attr_s=' __attribute__((nonstring))' if op.startswith('memtostr') else ''
                args=',pad' if op=='strtomem_pad' else ''
                functions.append(f'void {name}(unsigned char *out,const unsigned char *in,unsigned char pad){{unsigned char dst[{dn}]{attr_d};unsigned char src[{sn}]{attr_s};original_memcpy(dst,out,{dn});original_memcpy(src,in,{sn});{op}(dst,src{args});original_memcpy(out,dst,{dn});}}')
    p.write_text(pre+'\n'.join(extract(raw,n) for n in ('strnlen','memcpy','memset'))+'\n'+helpers[a:b]+'\n'+macros+'\n'+'\n'.join(functions)+'\n')
    refs=[];reports=[]
    for opt,ubsan in (('-O2',False),('-O3',False),('-O2',True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));fs={}
        for op in OPS:
            for dn in SIZES:
                for sn in SIZES:
                    f=getattr(lib,f'{op}_{dn}_{sn}');f.argtypes=[P,P,C.c_ubyte];f.restype=None;fs[op,dn,sn]=f
        refs.append(fs);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    neg=d/'negative.c';neg.write_text(p.read_text()+'\nvoid unknown_src(unsigned char *out,const unsigned char *src){unsigned char dst[8];memtostr(dst,src);original_memcpy(out,dst,8);}\n');bad=subprocess.run(['cc','-O2','-fno-builtin','-c',str(neg),'-o',str(d/'negative.o')],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60);assert bad.returncode!=0 and b'original object size contract' in bad.stderr
    return refs,reports,sha(p.read_bytes()),dict(exit_code=bad.returncode,diagnostic_sha256=sha(bad.stderr),expected_constant_size_diagnostic=True)
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in ('linux_string_v1','linux_string_write_v1','linux_string_pad_case_v1','linux_string_cstr_v1','linux_ctype_v1')]
    rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    needle=b'maxs:u64 = int.sub.wrap(ld,one)';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,39,9,{SRC.stem:src.replace(needle,b'maxs:u64 = int.sub.wrap(ld,ld)')} if wrong else None);return {op:f['native_linux_'+op+'_values_v1'] for op in OPS},g
def model(op,old,src,pad):
    if not old or not src or len(old)>65536 or len(src)>65536:return INVALID,old
    seq=src.split(b'\0',1)[0];take=min(len(seq),len(old)-1 if op.startswith('memtostr') else len(old));result=seq[:take]
    if op=='memtostr':result+=b'\0'
    elif op=='memtostr_pad':result+=b'\0'*(len(old)-take)
    elif op=='strtomem_pad':result+=bytes([pad&255])*(len(old)-take)
    return 0,result+old[len(result):]
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    macros,ex=original(a.linux);counts={op:0 for op in OPS};kunit=invalid=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha,size_negative=cbuild(c,macros);f,g=hbuild(comp,h)
        def row(op,src,dn,pad,shape=False):
            nonlocal kunit,invalid
            old=b'X'*dn;rc,want=model(op,old,src,pad);a0=Guard(src,True);b=WriteGuard(old,True)
            try:
                got=f[op](b.pointer if dn else b.base,dn,a0.pointer if src else a0.base,len(src),*([pad&MASK] if op=='strtomem_pad' else []));assert got==rc,(op,len(src),dn,got,rc);b.check(want)
                if rc==INVALID:invalid+=1;return
                for r in refs:
                    z=WriteGuard(old,True)
                    try:r[op,dn,len(src)](z.pointer,a0.pointer,pad&255);z.check(want)
                    finally:z.close()
                counts[op]+=1;kunit+=shape;stream.update(op.encode()+struct.pack('<QQ',dn,len(src))+want)
            finally:a0.close();b.close()
        # Original KUnit has four strtomem operations; its final comment says
        # padded but actual code calls the unpadded macro. Preserve actual.
        short=b'hi\0'+b'\0'*5;long=b'this is too long\0';assert len(long)==17
        row('strtomem',short,8,0,True);row('strtomem',long,8,0,True);row('strtomem_pad',short,8,0xaa,True);row('strtomem',long,8,0,True)
        for op in ('memtostr','memtostr_pad'):
            row(op,b'abcdefg',8,0,True);row(op,b'abc',8,0,True)
        rng=random.Random(24122592)
        for op in OPS:
            for dn in SIZES:
                for sn in SIZES:
                    for i in range(24):
                        src=bytearray(rng.randbytes(sn));pad=(i*31)&255
                        if op.startswith('strtomem') or i%2==0:src[i%sn]=0
                        row(op,bytes(src),dn,pad)
            for src,dn in ((b'',1),(b'a',0),(b'\0'*65537,1),(b'\0',65537)):row(op,src,dn,0)
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,True);a0=Guard(b'abc',True);b=WriteGuard(b'XXXX',True)
        try:assert mf['memtostr'](b.pointer,4,a0.pointer,3)==0;b.check(b'\0XXX')
        finally:a0.close();b.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<8*(1<<20)
    total=sum(counts.values());report=dict(status='PASS',scope='ordinary known positive caller array view projections of four exact header macros; actual fixed-size C arrays, object-size compile checks retained; no claim of original annotation checker or stock KUnit',linux_revision=REV,original_source_sha256=ORIGINAL_SHA,original_git_blob=ORIGINAL_BLOB,original_helpers_sha256=HELPERS_SHA,original_helpers_git_blob=HELPERS_BLOB,original_header_sha256=HEADER_SHA,original_header_git_blob=HEADER_BLOB,original_macro_excerpt_sha256=sha(macros.encode()),original_kunit_source_sha256=KUNIT_SHA,original_kunit_git_blob=KUNIT_BLOB,original_kunit_excerpt_sha256=sha(ex.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,graph=g,original_builds=creport,counts=counts,kunit_shape_rows=kunit,valid_rows=total,original_C_comparisons=3*total,adapter_invalid=invalid,result_stream_sha256=stream.hexdigest(),compiled_wrong_memtostr_bound_negative=mr['linked_sha256'],temporary_allocated_bytes=allocated,original_constant_size_negative=size_negative,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,total,kunit,invalid,allocated)
if __name__=='__main__':main()
