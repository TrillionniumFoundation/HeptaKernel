#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original and old provider comparisons, same ABI, ordinary byte views only."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_unaligned_fixed_native_v1 as old
import linux_unaligned_le64_unrolled_v2_generate as new
import argparse,json,hashlib,struct,tempfile,random,statistics
from pathlib import Path
assert __debug__
def build(comp,d,source,name):
    row=dict(module=name,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)));return build_graph(comp,[row],d,20,0)
def main():
    a=argparse.ArgumentParser();a.add_argument('compiler',type=Path);a.add_argument('output',type=Path);a=a.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=new.gen();assert src==new.SRC.read_bytes();rng=random.Random(24122509);stream=hashlib.sha256();counts={};checked=known_sentinel=bad=cbad=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();o=d/'old';o.mkdir();v=d/'new';v.mkdir();refs,creport,csha=old.cbuild(c);of,og=build(comp,o,old.SRC.read_bytes(),old.SRC.stem);nf,ng=build(comp,v,src,new.SRC.stem);assert og['modules'][0]['object_sha256']=='541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b';assert set(of)==set(nf)
        for e,w in old.PROFILES:
            n=e+str(w);size=w//8;order='little' if e=='le' else 'big';count=0
            for off in range(17):
                for j in range(256 if n=='le64' else 8):
                    data=rng.randbytes(off)+bytes([j])*size;value=rng.getrandbits(64)
                    # Regular guard-page rows and all bytes for specialized profile.
                    g=Guard(data,True);want=int.from_bytes(data[off:],order);after=data[:off]+(value&((1<<w)-1)).to_bytes(size,order)
                    try:
                        for f in (of,nf):
                            z=WriteGuard(data,True)
                            try:assert f['native_linux_get_unaligned_'+n+'_v1'](g.pointer,len(data),off)==want;assert f['native_linux_put_unaligned_'+n+'_v1'](z.pointer,len(data),off,value)==0;z.check(after)
                            finally:z.close()
                        for r in refs:
                            z=WriteGuard(data,True)
                            try:assert r[n][0](g.pointer+off)==want;r[n][1](z.pointer+off,value);z.check(after)
                            finally:z.close()
                        stream.update(struct.pack('<Q',want)+after);count+=1
                    finally:g.close()
            # Explicit low/high-bit and max extent, misalignment and trailing bytes.
            for off,extent in [(0,size),(1,size+4),(17,64),(0,65536),(65536-size,65536)]:
                for value in (0,1,1<<(w-1),(1<<w)-1,0x0123456789abcdef&((1<<w)-1)):
                    data=rng.randbytes(off)+value.to_bytes(size,order)+rng.randbytes(extent-off-size);g=Guard(data,False,off%8);after=data[:off]+((~value)&((1<<w)-1)).to_bytes(size,order)+data[off+size:]
                    try:
                        for f in (of,nf):
                            z=WriteGuard(data,False,off%8)
                            try:assert f['native_linux_get_unaligned_'+n+'_v1'](g.pointer,extent,off)==value;assert f['native_linux_put_unaligned_'+n+'_v1'](z.pointer,extent,off,(~value)&MASK)==0;z.check(after)
                            finally:z.close()
                            if w==64:
                                z=WriteGuard(b'\x91'*12,True)
                                try:assert f['native_linux_get_unaligned_'+n+'_checked_v1'](g.pointer,extent,off,z.pointer,12)==0;z.check(value.to_bytes(8,'little')+b'\x91'*4);checked+=1;known_sentinel+=value==INVALID
                                finally:z.close()
                        for r in refs:
                            z=WriteGuard(data,False,off%8)
                            try:assert r[n][0](g.pointer+off)==value;r[n][1](z.pointer+off,(~value)&MASK);z.check(after)
                            finally:z.close()
                        count+=1;stream.update(struct.pack('<Q',value)+after)
                    finally:g.close()
            counts[n]=count;dead=Guard(b'',True)
            try:
                for extent,off in ((0,0),(size-1,0),(size,1),(size,MASK),(65537,0),(MASK,0)):
                    for f in (of,nf):assert f['native_linux_get_unaligned_'+n+'_v1'](dead.base,extent,off)==INVALID;assert f['native_linux_put_unaligned_'+n+'_v1'](dead.base,extent,off,1)==INVALID;bad+=2
                if w==64:
                    for f in (of,nf):
                        for ie,off,oe in ((0,0,8),(8,0,7),(8,MASK,8),(65537,0,8),(8,0,65537)):
                            z=WriteGuard(b'\x91'*8,True)
                            try:assert f['native_linux_get_unaligned_'+n+'_checked_v1'](dead.base,ie,off,z.pointer,oe)==INVALID;z.check(z.data);cbad+=1
                            finally:z.close()
            finally:dead.close()
        md=d/'wrong';md.mkdir();needle=b'shift7:u64 = const() {"value":56}';assert src.count(needle)==2;mf,mr=build(comp,md,src.replace(needle,b'shift7:u64 = const() {"value":48}'),new.SRC.stem);g=Guard(b'\x01\x02\x03\x04\x05\x06\x07\x08',True);z=WriteGuard(b'\x91'*8,True)
        try:assert mf['native_linux_get_unaligned_le64_v1'](g.pointer,8,0)!=int.from_bytes(g.data,'little');assert mf['native_linux_put_unaligned_le64_v1'](z.pointer,8,0,int.from_bytes(g.data,'little'))==0;z.check(g.data[:-1]+g.data[-2:-1]);assert mf['native_linux_get_unaligned_be64_v1'](g.pointer,8,0)==int.from_bytes(g.data,'big');assert mf['native_linux_get_unaligned_le64_checked_v1'](g.pointer,8,0,z.pointer,8)==0;assert C.string_at(z.pointer,8)!=g.data;z.check(C.string_at(z.pointer,8))
        finally:g.close();z.close()
        exe=d/'bench';run('cc','-O2',str(ROOT/'tests/linux_unaligned_le64_unrolled_v2_bench.c'),'-ldl','-o',str(exe));runs=[]
        for i in (0,1):
            raw=run(str(exe),str(o/'ordinary-lib.so'),str(v/'ordinary-lib.so'),str(i)).decode();rows=[list(map(int,l.split())) for l in raw.splitlines()];assert len(rows)==12 and len(set(r[3] for r in rows))==1
            runs.append(dict(start=i,rows=rows,median_new_over_old_get=statistics.median(r[1] for r in rows if r[0]==1)/statistics.median(r[1] for r in rows if r[0]==0),median_new_over_old_put=statistics.median(r[2] for r in rows if r[0]==1)/statistics.median(r[2] for r in rows if r[0]==0)))
    n=sum(counts.values());report=dict(status='PASS',scope='ordinary caller-owned fixed endian byte views; unchanged bounds; no kernel/device operations',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',compiler_sha256=COMPILER_SHA,original_builds=creport,original_shim_source_sha256=csha,original_locks={p:dict(sha256=s,git_blob=b) for p,(s,b) in old.LOCK.items()},old_graph=og,new_graph=ng,valid_rows_by_profile=counts,valid_rows=n,original_C_comparisons=6*n,old_new_native_get_put_calls=4*n,checked_old_new_calls=checked,sentinel_values_checked=known_sentinel,noaccess_get_put_refusals=bad,checked_no_write_refusals=cbad,result_stream_sha256=stream.hexdigest(),compiled_wrong_unrolled_negative=mr['linked_sha256'],bench_c_sha256=sha((ROOT/'tests/linux_unaligned_le64_unrolled_v2_bench.c').read_bytes()),host_bench=dict(rows_per_round=65536,runs=runs,scope='local direct C host, ordinary buffer only; no kernel performance claim'),production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(n,6*n,checked,known_sentinel,bad,cbad,[(r['median_new_over_old_get'],r['median_new_over_old_put']) for r in runs])
if __name__=='__main__':main()
