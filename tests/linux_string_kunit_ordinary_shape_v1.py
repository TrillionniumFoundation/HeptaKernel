#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned original KUnit operation shapes for existing ordinary string candidates."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard,ORIGINAL_SHA,ORIGINAL_BLOB
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_strnlen_early_nul_native_v1 import REV,KUNIT_BLOB,KUNIT_SHA
import linux_string_cstr_native_v1 as cstr
import linux_string_set_native_v1 as sset
import linux_string_compare_native_v1 as cmp
import linux_string_cat_native_v1 as cat
import argparse,json,hashlib,struct,tempfile,shutil,os
from pathlib import Path
assert __debug__
NAMES=('linux_string_cat_v1','linux_string_cstr_v1','linux_string_set_v1','linux_string_compare_ctype_link_v2','linux_string_search_ctype_link_v2','linux_string_v1','linux_string_write_v1','linux_ctype_v1')
OPS=('strlen','strchr','strrchr','strspn','strcspn','strcmp','strcasecmp','strcat','strncat','strlcat')
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB;t=raw.decode();blocks=[]
    for name in ('strlen','strchr','strrchr','strspn','strcmp','strcmp_long_strings','strcasecmp','strcasecmp_long_strings','strcat','strncat','strlcat'):
        a=t.index('static void string_test_'+name+'(');b=t.index('\n}',a)+2;blocks.append(t[a:b])
    return '\n\n'.join(blocks)+'\n'
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    ex=original(a.linux);counts={op:0 for op in OPS};comparisons=0;digest=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);h=d/'h';h.mkdir();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in NAMES];rows=[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins];f,g=build_graph(comp,rows,h,43,12)
        refs={};receipts={}
        for tag,builder in (('cstr',cstr.build_c),('set',sset.build_c),('compare',cmp.cbuild),('cat',cat.cbuild)):
            q=d/tag;q.mkdir();r,cr,tu=builder(q);receipts[tag]=dict(original_builds=cr,original_tu_sha256=tu)
            for op in r[0]:refs[op]=[x[op] for x in r]
        def call(op,args,want,orig_args,convert=lambda v:v):
            nonlocal comparisons
            r=f['native_linux_'+op+'_v1'](*args);assert r==want,(op,r,want);orig=[convert(v(*orig_args)) for v in refs[op]];assert orig==[want]*len(orig),(op,orig,want);counts[op]+=1;comparisons+=len(orig);digest.update(op.encode()+struct.pack('<Q',r&MASK))
        for offset in range(16):
            for n in range(129):
                b=Guard(b'A'*n+b'\0'+b'A'*offset,True)
                try:
                    call('strlen',(b.pointer,len(b.data)),n,(b.pointer,))
                    for target,w in ((90,MASK),(65,n-1 if n else MASK)):
                        call('strrchr',(b.pointer,len(b.data),target),w,(b.pointer,target),lambda v:v-b.pointer if v else MASK)
                finally:b.close()
        txt=b'abcdefghijkl\0';b=Guard(txt,True)
        try:
            for i,x in enumerate(txt):call('strchr',(b.pointer,len(txt),x),i,(b.pointer,x),lambda v:v-b.pointer if v else MASK)
            call('strchr',(b.pointer,len(txt),122),MASK,(b.pointer,122),lambda v:v-b.pointer if v else MASK)
        finally:b.close()
        b=Guard(b'\0',True)
        try:
            for x,w in ((0,0),(97,MASK)):call('strchr',(b.pointer,1,x),w,(b.pointer,x),lambda v:v-b.pointer if v else MASK)
        finally:b.close()
        for text,accept,reject,wa,wr in ((b'foobar',b'',b'',0,6),(b'abba',b'abc',b'ABBA',4,4),(b'abba',b'a',b'b',1,1),(b'',b'abc',b'abc',0,0)):
            for op,pattern,w in (('strspn',accept,wa),('strcspn',reject,wr)):
                a0=Guard((text+b'\0').ljust(16,b'\0'),True);b=Guard((pattern+b'\0').ljust(16,b'\0'),True)
                try:call(op,(a0.pointer,16,b.pointer,16),w,(a0.pointer,b.pointer))
                finally:a0.close();b.close()
        def compare(op,l,r,sign):
            a0=Guard(l+b'\0',True);b=Guard(r+b'\0',True)
            try:
                # Exact generic strcmp and strcasecmp return differ in magnitude.
                x=l+b'\0';y=r+b'\0';want=0
                for u,v in zip(x,y):
                    if op=='strcasecmp' and u and v:u,v=ord(chr(u).lower()),ord(chr(v).lower())
                    if u!=v:want=(u-v)&MASK if op=='strcasecmp' else ((u>v)-(u<v))&MASK;break
                    if not u:break
                signed=C.c_int(want&0xffffffff).value;assert (signed>0)-(signed<0)==sign
                call(op,(a0.pointer,len(a0.data),b.pointer,len(b.data)),want,(a0.pointer,b.pointer),lambda v:v&MASK)
            finally:a0.close();b.close()
        for l,r,sign in ((b'Hello, Kernel!',b'Hello, Kernel!',0),(b'Hello, KUnit!',b'Hello, Kernel!',-1),(b'Hello, Kernel!',b'Hello, KUnit!',1),(b'',b'Non-empty string',-1),(b'',b'',0),(b'Abacaba',b'Abadaba',-1),(b'Just a string',b'Just a string and something else',-1)):compare('strcmp',l,r,sign)
        for l,r,sign in ((b'Hello, Kernel!',b'HeLLO, KErNeL!',0),(b'',b'',0),(b'a',b'B',-1),(b'B',b'a',1),(b'-+**.1230ghTTT~^',b'-+**.1230Ghttt~^',0)):compare('strcasecmp',l,r,sign)
        for op,first,second,lo,hi in (('strcmp',66,66,65,67),('strcasecmp',98,66,97,67)):
            x=bytearray([first]*2047);y=bytes([second]*2047);compare(op,bytes(x),y,0);x[1337]=lo;compare(op,bytes(x),y,-1);x[1337]=hi;compare(op,bytes(x),y,1)
        def catrows(op,seq):
            nonlocal comparisons
            state=b'\0'*8
            for source,limit,ret,expected_text in seq:
                inp=Guard(source,True);buf=WriteGuard(state,True);want=expected_text+b'\0'*(8-len(expected_text))
                try:
                    args=(buf.pointer,8,inp.pointer,len(source))+((limit,) if op!='strcat' else ())
                    got=f['native_linux_'+op+'_v1'](*args);assert got==ret,(op,got,ret);buf.check(want)
                    for ref in refs[op]:
                        z=WriteGuard(state,True)
                        try:
                            result=ref(z.pointer,inp.pointer,*((limit,) if op!='strcat' else ()))
                            assert (result if op=='strlcat' else int(result!=z.pointer))==ret;z.check(want)
                        finally:z.close()
                    counts[op]+=1;comparisons+=len(refs[op]);digest.update(op.encode()+struct.pack('<Q',got)+want);state=want
                finally:inp.close();buf.close()
        catrows('strcat',((b'\0',None,0,b''),(b'four\x00123\0',None,0,b'four'),(b'AB\0',None,0,b'fourAB')))
        catrows('strncat',((b'\0',0,0,b''),(b'\0',1,0,b''),(b'asdf\0',0,0,b''),(b'four\x00123\0',8,0,b'four'),(b'ABCD\0',2,0,b'fourAB')))
        catrows('strlcat',((b'\0',8,0,b''),(b'four\0',1,4,b''),(b'four\0',8,4,b'four'),(b'AB\0',8,6,b'fourAB'),(b'CD\0',7,8,b'fourAB'),(b'EFG\0',8,9,b'fourABE'),(b'1234\0',8,11,b'fourABE')))
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    total=sum(counts.values());assert total==6249 and comparisons==18732
    report=dict(status='PASS',scope='existing unchanged ordinary string candidates, exact pinned upstream KUnit operation shape projection, actual original C and guard oracle not stock kernel runtime',linux_revision=REV,original_source_sha256=ORIGINAL_SHA,original_git_blob=ORIGINAL_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_git_blob=KUNIT_BLOB,original_kunit_excerpt_sha256=sha(ex.encode()),compiler_sha256=COMPILER_SHA,graph=g,original_fixture_receipts=receipts,kunit_shape_rows=counts,valid_rows=total,original_C_comparisons=comparisons,result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,candidate_sources_changed=0,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,total,comparisons,allocated)
if __name__=='__main__':main()
