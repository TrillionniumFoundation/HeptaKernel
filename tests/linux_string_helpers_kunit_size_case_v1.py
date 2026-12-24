#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original string_helpers_kunit size/upper/lower ordinary host shapes."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,MASK,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
import linux_string_get_size_native_v1 as size
import linux_string_pad_case_native_v1 as pad
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,re
from pathlib import Path
assert __debug__
KUNIT_BLOB='9fbe91079c7ed04ca8648b45b38a72e104bdc3f9';KUNIT_SHA='a224551e5a6407f890f53d4e5192f13595e46672550a9f10248c330f017f1364'
NAMES=('linux_string_get_size_decimal_link_v2','linux_num_to_str_v1','linux_div_u64_scalar_v1','linux_string_pad_case_v1','linux_string_cstr_v1','linux_string_write_v1','linux_string_v1','linux_ctype_v1')
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_helpers_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB
    t=raw.decode();a=t.index('static void test_get_size(');b=t.index('\n}',a)+2;body=t[a:b];rows=[]
    def n(x):return MASK if x=='U64_MAX' else int(x)
    for x,y,decimal,binary in re.findall(r'test_string_get_size_one\((\w+), (\w+), "([^"]+)", "([^"]+)"\);',body):rows.append((n(x),n(y),decimal.encode(),binary.encode()))
    assert len(rows)==9 and '#define string_get_size_maxbuf 16' in t
    pairs={};blocks=[body]
    for op in ('upper','lower'):
        a=t.index('static const struct test_string strings_'+op+'[]');b=t.index('\n};',a)+3;body=t[a:b];blocks.append(body);pairs[op]=[(x.encode(),y.encode()) for x,y in re.findall(r'\.in = "([^"]+)",\s*\.out = "([^"]+)",',body)];assert len(pairs[op])==2
    return rows,pairs,'\n\n'.join(blocks)+'\n'
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    inputs,pairs,ex=original(a.linux);count=0;case_count=0;digest=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);h=d/'h';c=d/'c';pc=d/'pad';h.mkdir();c.mkdir();pc.mkdir();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==name) for name in NAMES];f,g=build_graph(comp,[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins],h,40,10);refs,creport,csha=size.cbuild(c);prefs,preport,psha=pad.cbuild(pc)
        for value,block,dexp,bexp in inputs:
            for flag,cut in ((0,b''),(1<<30,b' '),((1<<30)|(1<<31),b' B'),(1<<31,b'B')):
                for unit,expected in ((0,dexp),(1,bexp)):
                    expectation=bytes(x for x in expected if x not in cut);rc,out=size.check(f['native_linux_string_get_size_v1'],refs,value,block,unit|flag,b'\x91'*16,True,0);assert rc==len(expectation) and out[:rc+1]==expectation+b'\0',(value,block,unit,flag,expectation,out);digest.update(struct.pack('<Q',rc)+out);count+=1
        for op,rows in pairs.items():
            sym='string_'+op
            for inp,want in rows:
                a0=Guard(inp+b'\0',True);b=WriteGuard(b'\x91'*(len(inp)+1),True)
                try:
                    assert f['native_linux_'+sym+'_v1'](b.pointer,len(b.data),a0.pointer,len(a0.data))==0;b.check(want+b'\0')
                    for ref in prefs:
                        z=WriteGuard(b'\x91'*(len(inp)+1),True)
                        try:ref[sym](z.pointer,a0.pointer);z.check(want+b'\0')
                        finally:z.close()
                    assert (inp.upper() if op=='upper' else inp.lower())==want;case_count+=1;digest.update(want+b'\0')
                finally:a0.close();b.close()
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    assert (count,case_count)==(72,4);report=dict(status='PASS',scope='exact original string_helpers get_size and upper/lower values host projection; unchanged ordinary native objects, no stock KUnit runtime',linux_revision=REV,original_kunit_git_blob=KUNIT_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_excerpt_sha256=sha(ex.encode()),compiler_sha256=COMPILER_SHA,original_size_tu_sha256=csha,original_case_tu_sha256=psha,original_size_builds=creport,original_case_builds=preport,graph=g,shape_rows=dict(get_size=count,upper_lower=case_count),valid_rows=count+case_count,original_C_comparisons=count*len(refs)+case_count*len(prefs),result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,candidate_sources_changed=0,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,case_count,report['original_C_comparisons'],allocated)
if __name__=='__main__':main()
