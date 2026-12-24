#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original test_hexdump fixed synthetic bytes and deterministic all sampled shapes."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_strnlen_early_nul_native_v1 import REV
import linux_hex_dump_buffer_native_v1 as hd
import argparse,json,hashlib,struct,tempfile,shutil,os
from pathlib import Path
assert __debug__
TEST_BLOB='75164564598816d3e8c49b9a88782e70fe3e745b';TEST_SHA='3f1857a87a4845200fb8d998a53b8dd36d1cf5caffd9b701640cb20276be8409';SIZE=131
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/test_hexdump.c');assert sha(raw)==TEST_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==TEST_BLOB;t=raw.decode()
    a=t.index('static const unsigned char data_b[]');b=t.index('#define FILL_CHAR',a);tables=t[a:b]
    a=t.index('static void __init test_hexdump_prepare_test(');b=t.index('\n}',a)+2;prepare=t[a:b]
    a=t.index('ae = rs * 2');b=t.index('\n\ta = r == e',a);overflow=t[a:b]
    return tables,prepare,overflow
def fixture(d,parts):
    tables,prepare,overflow=parts;p=d/'expect.c';p.write_text('''#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#define __init
#define __initconst
#define FILL_CHAR '#'
#define CONFIG_CPU_BIG_ENDIAN 0
#define IS_ENABLED(x) (x)
#define is_power_of_2(x) ((x)>0 && ((x)&((x)-1))==0)
#define min_t(type,a,b) ((type)(a)<(type)(b)?(type)(a):(type)(b))
'''+tables+prepare+'''
const unsigned char *input_data(void){return data_b;}
void expected_full(size_t len,int rs,int gs,bool ascii,char *test){
 memset(test,FILL_CHAR,131);test_hexdump_prepare_test(len,rs,gs,test,131,ascii);
}
int expected_overflow(size_t buflen,size_t len,int rs,int gs,bool ascii,char *out){
 char test[131];int ae,he,e,f;
'''+overflow+'''
 memcpy(out,test,131);return e;
}
''');so=d/'expect.so';run('cc','-shared','-fPIC','-O2','-fno-builtin',str(p),'-o',str(so));lib=C.CDLL(str(so));lib.input_data.restype=P;lib.expected_full.argtypes=[U,C.c_int,C.c_int,C.c_bool,P];lib.expected_full.restype=None;lib.expected_overflow.argtypes=[U,U,C.c_int,C.c_int,C.c_bool,P];lib.expected_overflow.restype=C.c_int;return lib,sha(p.read_bytes()),sha(so.read_bytes())
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    parts=original(a.linux);digest=hashlib.sha256();counts=dict(normal_all_random_choices=0,overflow_all_random_choices=0)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';s=d/'shape';c.mkdir();h.mkdir();s.mkdir();refs,creport,csha=hd.cbuild(c);shape,ssha,sbin=fixture(s,parts);data=C.string_at(shape.input_data(),32)
        inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());names=('linux_hex_dump_buffer_link_v2','linux_hex_nibble_pack_v1','linux_ctype_v1');pins=[next(r for r in inv['selected_modules'] if r['module']==name) for name in names]
        expected_exports=sum(len(r['exports']) for r in pins);expected_imports=sum(len(r['recorded_relocations']) for r in pins);f,g=build_graph(comp,[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins],h,expected_exports,expected_imports);fn=f['native_linux_hex_dump_to_buffer_v1']
        def row(n,rs,gs,ascii,buflen,overflow):
            arr=(C.c_char*SIZE)();inp=data[:n]
            if overflow:rc=shape.expected_overflow(buflen,n,rs,gs,ascii,arr)
            else:shape.expected_full(n,rs,gs,ascii,arr);rc=C.string_at(arr,SIZE).index(b'\0')
            want=C.string_at(arr,SIZE)
            model_rc,model_data=hd.model(inp,rs,gs,ascii,b'#'*buflen);assert (model_rc,model_data+b'#'*(SIZE-buflen))==(rc,want),(n,rs,gs,ascii,buflen,model_rc,rc)
            a0=Guard(inp,True);b=WriteGuard(b'#'*SIZE,True)
            try:
                got=fn(b.pointer,buflen,a0.pointer,len(inp),hd.shape(rs,gs),int(ascii));assert got==rc;b.check(want)
                for ref in refs:
                    z=WriteGuard(b'#'*SIZE,True)
                    try:assert ref(a0.pointer,len(inp),rs,gs,z.pointer,buflen,ascii)==rc;z.check(want)
                    finally:z.close()
                counts['overflow_all_random_choices' if overflow else 'normal_all_random_choices']+=1;digest.update(struct.pack('<IIIIIQ',n,rs,gs,int(ascii),buflen,rc)+want)
            finally:a0.close();b.close()
        for rs in (16,32):
            for ascii in (False,True):
                for n in range(1,rs+1):
                    for gs in (4,2,8,1):row(n,rs,gs,ascii,SIZE,False)
                for gs in (1,2,4,8):
                    for n in range(gs,rs+1,gs):
                        for buflen in range(SIZE+1):row(n,rs,gs,ascii,buflen,True)
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    assert counts==dict(normal_all_random_choices=384,overflow_all_random_choices=23760);total=sum(counts.values())
    report=dict(status='PASS',scope='pinned original test_hexdump fixed synthetic input and exact expected builder; deterministic all possible original sampled shape choices, no original RNG/module_init/actual memory dump',linux_revision=REV,original_source_sha256=hd.hexlib.ORIGINAL_SHA,original_git_blob=hd.hexlib.ORIGINAL_BLOB,original_test_git_blob=TEST_BLOB,original_test_sha256=TEST_SHA,original_test_excerpt_sha256=sha('\n\n'.join(parts).encode()),expected_fixture_tu_sha256=ssha,expected_fixture_binary_sha256=sbin,original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_C_builds=creport,graph=g,counts=counts,valid_rows=total,original_C_comparisons=total*len(refs),result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,candidate_sources_changed=0,original_module_runtime='NOT_RUN',original_random_sampling='NOT_RUN',host_endian='little',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,total,report['original_C_comparisons'],allocated)
if __name__=='__main__':main()
