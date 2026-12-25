#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded supplied-view strnlen original NUL-stop behavior, distinct from old checked ABI."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard,ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,c_references
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_sized_strscpy_native_v1 import locked
import argparse,json,hashlib,struct,tempfile,re,random,shutil,os
from pathlib import Path
assert __debug__
REV='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';KUNIT_BLOB='0819ace5b027573c8a3cf422fe9fe413b789219a';KUNIT_SHA='0f98d3e397b63a03ffc53807b3e9e5dbfb7c0e7bb68b567b44a58b00b8e1f2a2';SRC=ROOT/'src/linux_strnlen_early_nul_v1.hepta'
def original_kunit(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB
    text=raw.decode();maxlen=int(re.search(r'#define STRING_TEST_MAX_LEN\s+(\d+)',text).group(1));maxoff=int(re.search(r'#define STRING_TEST_MAX_OFFSET\s+(\d+)',text).group(1));a=text.index('static void string_test_strnlen(');b=text.index('\n}',a)+2;return maxlen,maxoff,text[a:b]+'\n'
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();pin=next(r for r in json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text())['selected_modules'] if r['module']=='linux_string_v1');rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src))),dict(pin,source=(ROOT/'src/linux_string_v1.hepta').read_bytes())]
    needle=b'branch hit found(tx) advance(ti,tc,ts,tx)';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,5,0,{SRC.stem:src.replace(needle,b'branch hit advance(ti,tc,ts,tx) found(tx)')} if wrong else None)
    return f['native_linux_strnlen_early_nul_v1'],f['native_linux_strnlen_v1'],g
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB);ml,mo,excerpt=original_kunit(a.linux);assert (ml,mo)==(128,16)
    counts=dict(kunit_shaped_valid=0,additional_valid=0,old_checked_extent_gap=0,kunit_old_checked_extent_gap=0,adapter_invalid=0);stream=hashlib.sha256();gapstream=hashlib.sha256();witness=None
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=c_references(c);f,old,g=hbuild(comp,h)
        def valid(data,count,shape=False,expected=None):
            nonlocal witness
            pos=data[:count].find(b'\0');want=(pos if pos!=-1 else count) if expected is None else expected
            assert count<=65536 and (count<=len(data) or pos!=-1)
            b=Guard(data,True);ptr=b.pointer if count else b.base
            try:
                got=f(ptr,len(data),count);before=old(ptr,len(data),count);assert got==want,(data[:20],count,len(data),got,want);assert all(r['strnlen'](ptr,count)==want for r in refs)
                prev=want if count<=len(data) else INVALID;assert before==prev,(len(data),count,before,prev)
                counts['kunit_shaped_valid' if shape else 'additional_valid']+=1
                if prev==INVALID:
                    counts['old_checked_extent_gap']+=1;counts['kunit_old_checked_extent_gap']+=shape;gapstream.update(struct.pack('<QQQQ',len(data),count,before,got))
                if data==b'\0' and count==2 and witness is None:witness=dict(supplied_bytes='00',actual_view=1,count=2,original_C=[r['strnlen'](ptr,count) for r in refs],old_checked=before,new_early_nul=got)
                stream.update(struct.pack('<QQQQ',len(data),count,before,got))
            finally:b.close()
        # Original KUnit fixture uses actual page end plus offset bytes after NUL.
        # Recreate that exact remaining extent with a host-owned guard, not kernel vmalloc.
        for offset in range(mo):
            for n in range(ml+1):
                data=b'A'*n+b'\0'+b'A'*offset
                counts_to_test=([n-1] if n>0 else [])+([n-2] if n>1 else [])+[n,n+1,n+2,n+10]
                for count in counts_to_test:valid(data,count,True,min(n,count))
        assert counts['kunit_shaped_valid']==12336 and counts['kunit_old_checked_extent_gap']==1290 and witness is not None
        rng=random.Random(24122555)
        for data in (b'',b'\0',b'A',b'aa\0extra',b'x'*65535+b'\0',b'x'*65536,b'\0'*65537):
            for count in (0,1,2,10,127,65535,65536):
                if count<=len(data) or b'\0' in data[:count]:valid(data,count)
        for i in range(1000):
            data=bytes(rng.randrange(1,256) for _ in range(i%80))+b'\0'+rng.randbytes(i%13);count=rng.randrange(0,150);valid(data,count)
        for data,count in ((b'',1),(b'A',2),(b'abc',4),(b'A'*65535,65536),(b'\0',65537),(b'\0',MASK),(b'',65536)):
            b=Guard(data,True)
            try:assert f(b.base if not data else b.pointer,len(data),count)==INVALID;assert old(b.base if not data else b.pointer,len(data),count)==INVALID;counts['adapter_invalid']+=1
            finally:b.close()
        m=d/'wrong';m.mkdir();mf,_,mr=hbuild(comp,m,True);b=Guard(b'\0',True)
        try:assert mf(b.pointer,1,2)==INVALID
        finally:b.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS',scope='ordinary caller-owned bounded strnlen independent early-NUL candidate, original KUnit count/offset geometry host guard projection only; old checked ABI and other exports untouched, no actual KUnit or kernel',linux_revision=REV,original_source_sha256=ORIGINAL_SHA,original_git_blob=ORIGINAL_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_git_blob=KUNIT_BLOB,original_kunit_excerpt_sha256=sha(excerpt.encode()),original_kunit_shape=dict(max_len=ml,max_offset=mo),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_builds=creport,graph=g,counts=counts,original_C_comparisons=3*(counts['kunit_shaped_valid']+counts['additional_valid']),minimal_witness=witness,result_stream_sha256=stream.hexdigest(),old_extent_gap_stream_sha256=gapstream.hexdigest(),compiled_wrong_nul_negative=mr['linked_sha256'],temporary_allocated_bytes=allocated,old_abi_unchanged=True,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,witness,allocated)
if __name__=='__main__':main()
