#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure copied zone arithmetic with real cross-lane canonical log2 provider."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_zone_direct_values_v1_native as old
ROOT=Path(__file__).resolve().parents[1]
CALLSRC=ROOT/'src/linux_blk_zone_math_direct_values_v1.hepta'
PROVSRC=ROOT/'src/linux_blk_zone_no_math_scalar_v1.hepta'
CALL='native_linux_blk_zone_math_direct_values_v1'
PROV='native_linux_blk_zone_no_math_scalar_v1'
LOG='native_linux_ilog2_u32_fallback_v1'
BIT='native_linux_fls32_v1'
FLS64='native_linux_fls64_v1'
sha=old.sha
run=old.geo.run
req=old.req
U32,U64,ERR=old.U32,old.U64,old.ERR
external_pins=[
  ('dda5b0f47e9d3f5f708390276fc1b3f302db1db3','112f77de9e62c2da859ce146899e3e5fb95bc6e8','d27945ebff1a816d2c6949fa53c0400d9aa4dd71e65d18cee7fba6930619a2e3','505a0123eaf1cfa4bb7b9b9b0d30147314af853ccae3cc8d4cac4ef97a16c003'),
  ('9f21a045f7edf197d29d37674004d01aa7546d84','f64c03a973f19778d7dfe33166de4872fdf054fc','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a')]
old_object_pins=('f6e93580b2b6ff7ca55e064ac5c26ee049dbced8b4458b40ea3c6b82cb277e65','7dcdc59cd1ea5098bfeeaa1b724929b2666c082940c3d2f794f208f86b567016')
old_transcript='aee821c0e9a891b2f42e2ccd0c566816494da10f6c74f7410e91e1373f798b11'
def link(so,objs,caller=CALL,provider=PROV):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    lib=C.CDLL(str(so));f=getattr(lib,caller);g=getattr(lib,provider)
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    g.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64];g.restype=C.c_uint64
    return f,g
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original','log-provider','bit-provider'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==old.geo.PIN
    a.build.mkdir(parents=True,exist_ok=True)
    sources=[CALLSRC.read_bytes(),PROVSRC.read_bytes(),a.log_provider.read_bytes(),a.bit_provider.read_bytes()]
    for raw,(_,blob,src,_) in zip(sources[2:],external_pins):
        assert sha(raw)==src and H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==blob
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as temp:
        b=Path(temp);funcs=req.validate(a.original);orig=[req.oracle(b,funcs,opt) for opt in ('O0','O2')]
        old.geo.validate(a.original/'blkdev.h')
        def compile_set(label):
            objs=[b/(label+str(i)+'.o') for i in range(4)]
            for src,obj in zip(sources,objs):old.compile(compiler,src,obj)
            return objs
        x,y=compile_set('coldA'),compile_set('coldB')
        assert all(i.read_bytes()==j.read_bytes() for i,j in zip(x,y))
        for obj,pin in zip(x[2:],external_pins):assert sha(obj.read_bytes())==pin[3]
        expected=[{PROV:2},{LOG:1},{BIT:1,FLS64:1},{}]
        for obj,syms in zip(x,expected):
            raw=run(['readelf','-Wr',obj]).decode()
            assert raw.count('R_X86_64_PLT32')==sum(syms.values())
            assert {line.split()[-1] for line in run(['nm','-u',obj]).decode().splitlines()}==set(syms)
            for sym,count in syms.items():assert raw.count(sym)==count
        f,g=link(b/'direct.so',x);f2,g2=link(b/'reverse.so',y[::-1])
        oo=[b/'oldcaller.o',b/'oldprovider.o']
        for obj,src,pin in zip(oo,(old.CALLER.read_bytes(),old.PROVIDER.read_bytes()),old_object_pins):
            old.compile(compiler,src,obj);assert sha(obj.read_bytes())==pin
        fo,go=link(b/'old.so',oo,old.CALLSYM,old.PROVSYM)
        rows=[];chunks=[0,1,2,3,4,5,7,8,9,511,512,513,1<<31,U32];positions=[0,1,511,512,513,U32,U32+1,U64-1,U64];sizes=[0,1,511,512,513,4096,U32]
        for c in chunks:
            for s0 in sorted(set(positions+[max(c-1,0),c,c+1])):
                for cap in sorted(set([0,1,s0,(s0+c)&U64,(s0+c+1)&U64,U64])):
                    for size in sizes:
                        for zoned in (0,1):
                            if c or not zoned:rows.append((s0,c,cap,13,7,size,zoned))
        rng=random.Random(0x20AE)
        for _ in range(15000):rows.append((rng.randrange(1<<64),rng.randrange(1,1<<32),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(2)))
        d=H.sha256()
        for k,row in enumerate(rows):
            result=req.model(*row);assert all(req.cref(c,row)==result for c in orig)
            assert all(req.call(fn,row,skew=k%8)==(0,result) for fn in (f,f2,fo))
            d.update(struct.pack('<10Q',*row,*result))
        assert d.hexdigest()==old_transcript
        domain=0
        for sector in (0,1,2,U32,U32+1,1<<63,U64):
            for chunk in (0,1,2,3,5,7,9,511,512,513,U32,U32-1):
                for act in (0,1):
                    want=ERR if act and not chunk else ((sector>>(chunk.bit_length()-1))&U32) if act else 0
                    assert g(sector,chunk,act)==g2(sector,chunk,act)==go(sector,chunk,act)==want;domain+=1
            for chunk,act in ((1<<32,0),(U64,1),(1,2),(0,U64)):
                assert g(sector,chunk,act)==g2(sector,chunk,act)==go(sector,chunk,act)==ERR;domain+=1
        missing=0
        for i,sym in ((1,PROV),(2,LOG),(3,BIT)):
            r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',*[v for j,v in enumerate(x) if i!=j]],capture_output=True)
            assert r.returncode!=0 and sym.encode() in r.stderr;missing+=1
        wrong=[(1,b'narrow:u64 = bit.and(wide,mask)',b'narrow:u64 = bit.or(wide,mask)'),(2,b'r:i32 = int.sub.wrap(loc32,one)',b'r:i32 = int.add.wrap(loc32,one)'),(3,b'initial_index:u64 = const() {"value":1}',b'initial_index:u64 = const() {"value":2}')]
        witness=(1024,512,4096,512,128,512,1);inactive=(*witness[:-1],0)
        for i,needle,replacement in wrong:
            assert needle in sources[i];mut=b/('mut'+str(i)+'.o');old.compile(compiler,sources[i].replace(needle,replacement,1),mut)
            objs=x[:];objs[i]=mut;bad,_=link(b/('wrong'+str(i)+'.so'),objs)
            assert req.call(bad,witness)!=(0,req.model(*witness))
            assert req.call(bad,inactive)==(0,req.model(*inactive))
        wrongtype=sources[1].replace(b'(u32) -> (i32)',b'(u32) -> (u64)',1);r=S.run([str(compiler)],input=wrongtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        refusals=0
        for row in ((0,0,0,0,0,0,1),(0,1,0,0,0,0,2)):
            for fn in (f,f2):
                assert req.call(fn,row)==(ERR,None) and req.call(fn,row,il=55)==(ERR,None);refusals+=2
        receipt={'status':'PASS','scope':'pure copied zone number/capacity/straddle math typed chain; no live zone/device', 'caller_source_sha256':sha(sources[0]),'provider_source_sha256':sha(sources[1]),'caller_object_sha256':sha(x[0].read_bytes()),'provider_object_sha256':sha(x[1].read_bytes()),'compiler_sha256':old.geo.PIN,'log_provider_repository_commit':external_pins[0][0],'log_provider_git_blob':external_pins[0][1],'log_provider_source_sha256':external_pins[0][2],'log_provider_object_sha256':external_pins[0][3],'bit_provider_repository_commit':external_pins[1][0],'bit_provider_git_blob':external_pins[1][1],'bit_provider_source_sha256':external_pins[1][2],'bit_provider_object_sha256':external_pins[1][3],'cold_objects_identical':True,'comparison_rows':len(rows),'historical_object_hashes':old_object_pins,'historical_transcript_exact':True,'original_profiles':['O0','O2'],'transcript_sha256':d.hexdigest(),'provider_direct_domain_checks':domain,'caller_relocations':2,'direct_relocations':5,'actual_objects':4,'missing_provider_link_refusals':missing,'same_symbol_wrong_providers_detected':len(wrong),'wrong_provider_inactive_bypass':True,'typed_mismatch_refused':True,'adapter_no_write_refusals':refusals,'original_source_lock_sha256':sha(req.LOCK.read_bytes()),'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
