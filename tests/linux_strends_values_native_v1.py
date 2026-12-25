#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned original header suffix predicate on ordinary caller-owned C strings."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard,ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,extract
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_sized_strscpy_native_v1 import locked
from linux_sized_strscpy_early_nul_native_v1 import REV,KUNIT_BLOB,KUNIT_SHA,HEADER_BLOB,HEADER_SHA
import argparse,json,hashlib,struct,tempfile,random,shutil,os
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_strends_values_v1.hepta'
def original(linux):
    h=run('git','-C',str(linux),'show',REV+':include/linux/string.h');assert sha(h)==HEADER_SHA and hashlib.sha1(b'blob '+str(len(h)).encode()+b'\0'+h).hexdigest()==HEADER_BLOB;t=h.decode();a=t.index('static inline bool __attribute__((nonnull(1, 2)))\nstrends(');b=t.index('\n}',a)+2
    k=run('git','-C',str(linux),'show',REV+':lib/tests/string_kunit.c');assert sha(k)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(k)).encode()+b'\0'+k).hexdigest()==KUNIT_BLOB;u=k.decode();x=u.index('static void string_test_strends(');y=u.index('\n}',x)+2;return t[a:b]+'\n',u[x:y]+'\n'
def cbuild(d,header):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB);p=d/'original.c';p.write_text('#include <stddef.h>\n#include <stdbool.h>\n#define strlen original_strlen\n#define strcmp original_strcmp\n'+extract(raw,'strlen')+'\n'+extract(raw,'strcmp')+'\n'+header+'\nunsigned original(const char *a,const char *b){return strends(a,b);}\n')
    refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));fn=lib.original;fn.argtypes=[P,P];fn.restype=C.c_uint;refs.append(fn);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pin=next(r for r in inv['selected_modules'] if r['module']=='linux_string_cstr_v1');rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src))),dict(pin,source=(ROOT/'src'/(pin['module']+'.hepta')).read_bytes())]
    needle=b'base:u64 = int.sub.wrap(pn,pm)';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,5,2,{SRC.stem:src.replace(needle,b'base:u64 = const() {"value":0}')} if wrong else None);return f['native_linux_strends_values_v1'],g
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    head,ex=original(a.linux);cases=[(b'foo-bar',b'bar',True),(b'foo-bar',b'-bar',True),(b'foobar',b'foobar',True),(b'foobar',b'',True),(b'bar',b'foobar',False),(b'',b'foo',False),(b'foobar',b'ba',False),(b'',b'',True)]
    rng=random.Random(24122589);count=0;shape=0;invalid=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=cbuild(c,head);f,g=hbuild(comp,h)
        def row(left,right,shape_expected=None):
            nonlocal count,shape,invalid
            x=left[:65536].find(b'\0');y=right[:65536].find(b'\0')
            want=INVALID if x<0 or y<0 else int(left[:x].endswith(right[:y]))
            a0=Guard(left,True);b=Guard(right,True)
            try:
                got=f(a0.pointer if left else a0.base,len(left),b.pointer if right else b.base,len(right));assert got==want,(left[:16],right[:16],got,want)
                if want==INVALID:invalid+=1;return
                assert all(r(a0.pointer,b.pointer)==want for r in refs)
                if shape_expected is not None:assert int(shape_expected)==want;shape+=1
                count+=1;stream.update(struct.pack('<Q',got))
            finally:a0.close();b.close()
        for l,r,w in cases:row(l+b'\0',r+b'\0',w)
        for x in range(1,256):
            for y in (1,65,97,255,x):row(bytes([x,y,0]),bytes([y,0]));row(bytes([x,y,0]),bytes([x,0]))
        for i in range(2000):
            l=rng.randbytes(i%128);r=l[-(i%80):] if i%2 else rng.randbytes(i%48);row(l+b'\0'+b'X',r+b'\0'+b'Y')
        for l,r in ((b'',b'\0'),(b'\0',b''),(b'a',b'\0'),(b'\0',b'a'),(b'a'*65535+b'\0',b'a\0'),(b'a'*65536+b'\0',b'a\0'),(b'a'*65535+b'\0',b'a'*65535+b'\0')):row(l,r)
        m=d/'m';m.mkdir();mf,mr=hbuild(comp,m,True);l=Guard(b'foo-bar\0',True);r=Guard(b'bar\0',True)
        try:assert mf(l.pointer,8,r.pointer,4)==0 and f(l.pointer,8,r.pointer,4)==1
        finally:l.close();r.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS',scope='ordinary supplied C-string suffix bool, exact original header helper and upstream KUnit-shaped cases only, no actual KUnit',linux_revision=REV,original_source_sha256=ORIGINAL_SHA,original_git_blob=ORIGINAL_BLOB,original_header_sha256=HEADER_SHA,original_header_git_blob=HEADER_BLOB,original_header_excerpt_sha256=sha(head.encode()),original_kunit_source_sha256=KUNIT_SHA,original_kunit_git_blob=KUNIT_BLOB,original_kunit_excerpt_sha256=sha(ex.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_builds=creport,graph=g,valid_rows=count,kunit_shape_rows=shape,original_C_comparisons=3*count,adapter_invalid=invalid,result_stream_sha256=stream.hexdigest(),compiled_wrong_base_negative=mr['linked_sha256'],temporary_allocated_bytes=allocated,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,shape,invalid,allocated)
if __name__=='__main__':main()
