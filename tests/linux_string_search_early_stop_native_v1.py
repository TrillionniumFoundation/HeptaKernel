#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate ordinary early-match/NUL bounded search projections."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard,ORIGINAL_SHA,ORIGINAL_BLOB
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_search_native_v1 import cbuild
from linux_strnlen_early_nul_native_v1 import REV,KUNIT_BLOB,KUNIT_SHA
import argparse,json,hashlib,struct,tempfile,random,shutil,os
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_string_search_early_stop_v1.hepta';OPS=('strnchr','strnchrnul')
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB
    t=raw.decode();a=t.index('static void string_test_strnchr(');b=t.index('\n}',a)+2;return t[a:b]+'\n'
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in ('linux_string_search_ctype_link_v2','linux_ctype_v1')]
    rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]+[dict(p,source=(ROOT/'src'/(p['module']+'.hepta')).read_bytes()) for p in pins]
    needle=b'branch ex_complete absent(ex_index,ex_fallback) invalid()';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,24,2,{SRC.stem:src.replace(needle,b'branch ex_complete absent(ex_index,ex_fallback) absent(ex_index,ex_fallback)')} if wrong else None)
    return {op:f['native_linux_'+op+'_early_stop_v1'] for op in OPS},{op:f['native_linux_'+op+'_v1'] for op in OPS},g
def model(op,data,n,target):
    if n>65536:return INVALID
    for i,value in enumerate(data[:n]):
        if value==target&255:return i
        if not value:return i if op=='strnchrnul' else MASK
    if n>len(data):return INVALID
    return n if op=='strnchrnul' else MASK
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    ex=original(a.linux);counts={op:dict(kunit_shape=0,kunit_old_gap=0,additional_valid=0,additional_old_gap=0,adapter_invalid=0) for op in OPS};stream=hashlib.sha256();gaps=hashlib.sha256();witness={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=cbuild(c);f,old,g=hbuild(comp,h)
        def row(op,data,n,target,shape=False,name=None,null_ptr=False):
            want=model(op,data,n,target);b=Guard(data,True);ptr=0 if null_ptr else b.pointer if n and data else b.base
            try:
                got=f[op](ptr,len(data),n,target&MASK);prev=old[op](ptr,len(data),n,target&MASK);assert got==want,(op,data[:16],n,target,got,want);before=want if n<=65536 and n<=len(data) else INVALID;assert prev==before
                z=counts[op]
                if want==INVALID:z['adapter_invalid']+=1;return
                rr=[r[op](ptr,n,C.c_int(target&0xffffffff).value) for r in refs];original=[(v-ptr if v else MASK) for v in rr] if op=='strnchr' else [v-ptr for v in rr];assert original==[want]*3,(op,n,target,original,want)
                z['kunit_shape' if shape else 'additional_valid']+=1
                if before==INVALID:z['kunit_old_gap' if shape else 'additional_old_gap']+=1;gaps.update(op.encode()+struct.pack('<QQQQQ',len(data),n,target&MASK,before,got))
                if name:witness[name]=dict(data_hex=data.hex(),actual_view=len(data),count=n,target=target,original_C=original,old_checked=prev,new=got)
                stream.update(op.encode()+struct.pack('<QQQQQ',len(data),n,target&MASK,before,got))
            finally:b.close()
        txt=b'abcdefghijkl\0'
        for i in range(13):
            for n in range(14):row('strnchr',txt,n,txt[i],True)
        row('strnchr',b'\0',0,0,True);row('strnchr',b'\0',1,0,True);row('strnchr',b'\0',1,97,True);row('strnchr',b'',0,0,True,null_ptr=True)
        assert counts['strnchr']['kunit_shape']==186 and counts['strnchr']['kunit_old_gap']==0
        for op in OPS:
            row(op,b'A',2,65,name=op+'_minimal_hit');row(op,b'\0',2,65,name=op+'_minimal_nul')
            for x in range(256):
                for target in (0,1,65,97,255,x,x+256,-1):
                    for n in (0,1,2):row(op,bytes([x]),n,target)
            rng=random.Random(24122574)
            for i in range(1200):
                data=rng.randbytes(i%80)+b'\0'+rng.randbytes(i%17);row(op,data,rng.randrange(0,150),rng.randrange(-256,512))
            for data,n,target in ((b'',1,0),(b'A',2,66),(b'A'*65536,65536,66),(b'A'*65535,65536,66),(b'\0',65536,65),(b'\0',65537,0),(b'\0',MASK,0)):
                row(op,data,n,target)
        m=d/'wrong';m.mkdir();mf,_,mr=hbuild(comp,m,True);b=Guard(b'A',True)
        try:assert f['strnchrnul'](b.pointer,1,2,66)==INVALID and mf['strnchrnul'](b.pointer,1,2,66)==1
        finally:b.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    total=sum(v['kunit_shape']+v['additional_valid'] for v in counts.values())
    report=dict(status='PASS',scope='separate ordinary supplied-view strnchr and strnchrnul early match/NUL; original KUnit strnchr ordinary cases projected exactly, no KUnit gap and no actual KUnit',linux_revision=REV,original_source_sha256=ORIGINAL_SHA,original_git_blob=ORIGINAL_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_git_blob=KUNIT_BLOB,original_kunit_excerpt_sha256=sha(ex.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,graph=g,original_builds=creport,counts=counts,valid_rows=total,original_C_comparisons=3*total,witness=witness,result_stream_sha256=stream.hexdigest(),old_extent_gap_stream_sha256=gaps.hexdigest(),compiled_unresolved_end_negative=mr['linked_sha256'],initial_source_compile_exit=2,initial_source_correction='fix absent block arity and separate exhausted decision; no acceptance before rebuilt',temporary_allocated_bytes=allocated,old_abi_unchanged=True,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,total,witness,allocated)
if __name__=='__main__':main()
