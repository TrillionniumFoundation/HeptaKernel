#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary strncmp/strncasecmp early termination, separate checked-view candidates."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard,ORIGINAL_SHA,ORIGINAL_BLOB
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_search_native_v1 import cbuild
from linux_strnlen_early_nul_native_v1 import REV,KUNIT_BLOB,KUNIT_SHA
import argparse,json,hashlib,struct,tempfile,re,random,shutil,os
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_string_compare_early_stop_v1.hepta';OPS=('strncmp','strncasecmp')
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB
    text=raw.decode();length=int(re.search(r'#define STRCMP_LARGE_BUF_LEN\s+(\d+)',text).group(1));point=int(re.search(r'#define STRCMP_CHANGE_POINT\s+(\d+)',text).group(1));blocks=[]
    for name in ('strcmp_fill_buffers','string_test_strncmp','string_test_strncmp_long_strings','string_test_strncasecmp','string_test_strncasecmp_long_strings'):
        a=text.index('static void '+name+'(');b=text.index('\n}',a)+2;blocks.append(text[a:b])
    return length,point,'\n\n'.join(blocks)+'\n'
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in ('linux_string_search_ctype_link_v2','linux_ctype_v1')]
    rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]+[dict(p,source=(ROOT/'src'/(p['module']+'.hepta')).read_bytes()) for p in pins]
    needle=b'branch ex_complete equal() invalid()';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,24,4,{SRC.stem:src.replace(needle,b'branch ex_complete equal() equal()')} if wrong else None)
    return {op:f['native_linux_'+op+'_early_stop_v1'] for op in OPS},{op:f['native_linux_'+op+'_v1'] for op in OPS},g
def model(op,a,b,n):
    if n>65536:return INVALID
    for x,y in zip(a[:n],b[:n]):
        if not x or not y:return ((x-y) if op=='strncasecmp' else ((x>y)-(x<y)))&MASK
        if op=='strncasecmp':x,y=ord(chr(x).lower()),ord(chr(y).lower())
        if x!=y:return ((x-y) if op=='strncasecmp' else ((x>y)-(x<y)))&MASK
    return 0 if n<=min(len(a),len(b)) else INVALID
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    length,point,excerpt=original(a.linux);assert (length,point)==(2048,1337)
    counts={op:dict(kunit_shape=0,kunit_old_gap=0,additional_valid=0,other_old_gap=0,adapter_invalid=0) for op in OPS};witness={};stream=hashlib.sha256();gap=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=cbuild(c);f,old,g=hbuild(comp,h)
        def row(op,left,right,n,kunit=False,witness_name=None):
            want=model(op,left,right,n);a=Guard(left,True);b=Guard(right,True);ap=a.pointer if n and left else a.base;bp=b.pointer if n and right else b.base
            try:
                got=f[op](ap,len(left),bp,len(right),n);prev=old[op](ap,len(left),bp,len(right),n);assert got==want,(op,left[:32],right[:32],n,got,want);before=want if n<=min(len(left),len(right)) and n<=65536 else INVALID;assert prev==before
                z=counts[op]
                if want==INVALID:z['adapter_invalid']+=1;return
                original=[r[op](ap,bp,n)&MASK for r in refs];assert original==[want]*3
                z['kunit_shape' if kunit else 'additional_valid']+=1
                if before==INVALID:z['kunit_old_gap' if kunit else 'other_old_gap']+=1;gap.update(op.encode()+struct.pack('<QQQQQ',len(left),len(right),n,prev,got))
                if witness_name:witness[witness_name]=dict(left_hex=left.hex(),right_hex=right.hex(),count=n,left_view=len(left),right_view=len(right),original_C=original,old_checked=prev,new=got)
                stream.update(op.encode()+struct.pack('<QQQQQ',len(left),len(right),n,prev,got))
            finally:a.close();b.close()
        def text(op,l,r,n,w=None):row(op,l.encode()+b'\0',r.encode()+b'\0',n,True,w)
        for l,r,n,w in (
            ('Hello, KUnit!','Hello, KUnit!',13,None),('Hello, KUnit!','Hello, Kernel!',13,None),('Hello, Kernel!','Hello, KUnit!',0,None),('Abacaba','Abadaba',3,None),('Abacaba','Abadaba',4,None),
            ('Just a string','Just a string and something else',len('Just a string and something else'),'upstream_prefix'),('Just a string','Just a string and something else',len('Just a string'),None)):
            text('strncmp',l,r,n,w)
        for l,r,n in (('AbAcAbA','Abacaba',7),('AbaCaBa','abaCaDa',5),('a','B',1),('B','a',1),('Abacaba','Not abacaba',0)):text('strncasecmp',l,r,n)
        for op,a0,b0,lo,hi in (('strncmp',66,66,65,67),('strncasecmp',98,66,97,67)):
            aa=bytearray([a0]*(length-1)+[0]);bb=bytes([b0]*(length-1)+[0]);row(op,bytes(aa),bb,length,True);aa[point]=lo;row(op,bytes(aa),bb,length,True);aa[point]=hi;row(op,bytes(aa),bb,length,True);row(op,bytes(aa),bb,point,True);row(op,bytes(aa),bb,point+1,True)
        assert counts['strncmp']['kunit_shape']==12 and counts['strncasecmp']['kunit_shape']==10 and counts['strncmp']['kunit_old_gap']==1 and counts['strncasecmp']['kunit_old_gap']==0
        for op in OPS:
            row(op,b'\0',b'A',2,witness_name=op+'_minimal_nul');row(op,b'A',b'B',2,witness_name=op+'_minimal_diff')
            for x in range(256):
                for y in (0,1,65,97,255,x):
                    for n in (0,1,2):row(op,bytes([x]),bytes([y]),n)
            for left,right,n in ((b'',b'',0),(b'',b'x',1),(b'a',b'A',2),(b'a',b'a',2),(b'x'*65536,b'x'*65536,65536),(b'x'*65535,b'x'*65535,65536),(b'\0',b'\0',65536),(b'\0',b'\0',65537)):
                row(op,left,right,n)
            rng=random.Random(24122566)
            for i in range(1000):
                a0=rng.randbytes(i%64)+b'\0';b0=a0 if i%3==0 else rng.randbytes(i%65)+b'\0';row(op,a0,b0,rng.randrange(0,100))
        m=d/'wrong';m.mkdir();mf,_,mr=hbuild(comp,m,True);a0=Guard(b'a',True);b0=Guard(b'A',True)
        try:assert mf['strncasecmp'](a0.pointer,1,b0.pointer,1,2)==0 and f['strncasecmp'](a0.pointer,1,b0.pointer,1,2)==INVALID
        finally:a0.close();b0.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    total=sum(v['kunit_shape']+v['additional_valid'] for v in counts.values())
    report=dict(status='PASS',scope='ordinary supplied-view strncmp and strncasecmp early stop candidates, exact host projection of pinned comparison KUnit cases; no stock KUnit or kernel',linux_revision=REV,original_source_sha256=ORIGINAL_SHA,original_git_blob=ORIGINAL_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_git_blob=KUNIT_BLOB,original_kunit_excerpt_sha256=sha(excerpt.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,graph=g,original_builds=creport,counts=counts,valid_rows=total,original_C_comparisons=3*total,witness=witness,result_stream_sha256=stream.hexdigest(),old_extent_gap_stream_sha256=gap.hexdigest(),compiled_unresolved_equal_negative=mr['linked_sha256'],temporary_allocated_bytes=allocated,old_abi_unchanged=True,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,total,witness,allocated)
if __name__=='__main__':main()
