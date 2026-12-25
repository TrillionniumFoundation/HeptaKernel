#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full original dense memset16/32/64 KUnit shape in bounded host-owned guard buffers."""
from linux_string_native_v1 import C,ROOT,COMPILER_SHA,sha,run,ORIGINAL_SHA,ORIGINAL_BLOB
from linux_string_write_native_v1 import WriteGuard,build_c
from linux_ordinary_graph_builder_v3 import build_graph
from linux_strnlen_early_nul_native_v1 import REV,KUNIT_BLOB,KUNIT_SHA
import argparse,json,hashlib,struct,tempfile,shutil,os
from pathlib import Path
assert __debug__
OPS=(('memset16',2,0xb1b2),('memset32',4,0xb1b2b3b4),('memset64',8,0xb1b2b3b4b5b6b7b8))
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB;t=raw.decode();parts=[]
    for name,_,_ in OPS:
        a=t.index('static void string_test_'+name+'(');b=t.index('\n}',a)+2;parts.append(t[a:b])
    return '\n\n'.join(parts)+'\n'
def wrong_value_control(comp,rows,d):
    source=rows[0]['source'];needle=b'eight:u64 = const() {"value":8}';assert source.count(needle)==1
    mutant,mr=build_graph(comp,rows,d,5,0,{'linux_string_write_v1':source.replace(needle,b'eight:u64 = const() {"value":0}')});b=WriteGuard(b'\xa1'*4,True)
    try:assert mutant['native_linux_memset16_v1'](b.pointer,4,0xb1b2,1)==0;b.check(b'\xb2\xb2\xa1\xa1')
    finally:b.close()
    return mr['linked_sha256']
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    ex=original(a.linux);counts={};digest=hashlib.sha256();logical_bytes=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);h=d/'h';c=d/'c';h.mkdir();c.mkdir();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pin=next(r for r in inv['selected_modules'] if r['module']=='linux_string_write_v1');rows=[dict(pin,source=(ROOT/'src'/(pin['module']+'.hepta')).read_bytes())];f,g=build_graph(comp,rows,h,5,0);refs,creport,csha=build_c(c)
        for op,width,value in OPS:
            initial=b'\xa1'*(512*width);unit=value.to_bytes(width,'little');size=len(initial);buff=[WriteGuard(initial,True) for _ in range(3)];baseline=[b.before for b in buff];assert all(b.pointer%width==0 for b in buff);nrows=0
            try:
                for i in range(256):
                    offset=i*width
                    for j in range(256):
                        want=initial[:offset]+unit*j+initial[offset+j*width:]
                        for k,b in enumerate(buff):
                            C.memset(b.pointer,0xa1,size);assert C.string_at(b.start,b.room)==baseline[k];b.before=baseline[k]
                            if k==0:assert f['native_linux_'+op+'_v1'](b.pointer+offset,size-offset,value,j)==0
                            else:assert refs[k-1][op](b.pointer+offset,value,j)==b.pointer+offset
                            b.check(want)
                        digest.update(op.encode()+struct.pack('<II',i,j)+want);nrows+=1;logical_bytes+=size*3
                counts[op]=nrows;assert nrows==65536
            finally:
                for b in buff:b.close()
        m=d/'wrong';m.mkdir();wrong=wrong_value_control(comp,rows,m)
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    total=sum(counts.values());assert total==196608
    report=dict(status='PASS',scope='full exact upstream memset16/32/64 KUnit operation geometry ordinary host guard projection, existing unchanged HIA writes and original C only; no kernel allocator or actual KUnit',linux_revision=REV,original_source_sha256=ORIGINAL_SHA,original_git_blob=ORIGINAL_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_git_blob=KUNIT_BLOB,original_kunit_excerpt_sha256=sha(ex.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_builds=creport,graph=g,counts=counts,kunit_shape_rows=total,original_C_comparisons=2*total,logical_checked_payload_bytes=logical_bytes,result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,compiled_wrong_value_negative=wrong,candidate_sources_changed=0,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,total,2*total,logical_bytes,allocated)
if __name__=='__main__':main()
