#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real ordinary typed HIA caller/provider relocation and scalar parity."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S
import tempfile
import test_linux_blk_stack_values_v1_native as req
import test_linux_blk_geometry_values_v1_native as geo

ROOT=Path(__file__).resolve().parents[1]
CALLER=ROOT/'src/linux_blk_stack_direct_values_v1.hepta'
PROVIDER=ROOT/'src/linux_blk_stack_scalar_providers_v1.hepta'
CALLSYM='native_linux_blk_stack_direct_values_v1'
PROVSYM='native_linux_blk_boundaries_compatible_scalar_v1'
FACTOR='native_linux_blk_pow2_factor_scalar_v1'
ERR=(1<<64)-22
U32=(1<<32)-1
U64=(1<<64)-1
def sha(raw):return H.sha256(raw).hexdigest()
def compile(compiler,src,obj):
    obj.write_bytes(geo.run([str(compiler)],input=src,env={'PATH':''}))
    header=geo.run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in header and 'Advanced Micro Devices X86-64' in header
def link(path,*objs):
    geo.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in geo.run(['readelf','-Wd',path]).decode()
    lib=C.CDLL(str(path))
    f=getattr(lib,CALLSYM);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    g=getattr(lib,PROVSYM);g.argtypes=[C.c_uint64,C.c_uint64];g.restype=C.c_uint64
    h=getattr(lib,FACTOR);h.argtypes=[C.c_uint64];h.restype=C.c_uint64
    return f,g,h
def assert_link_refusal(path,*objs):
    r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs],capture_output=True)
    assert r.returncode!=0 and PROVSYM.encode() in r.stderr
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',required=True,type=Path);p.add_argument('--build',required=True,type=Path)
    p.add_argument('--original',required=True,type=Path)
    a=p.parse_args();compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==geo.PIN
    a.build.mkdir(parents=True,exist_ok=True)
    cs=CALLER.read_bytes();ps=PROVIDER.read_bytes()
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as temp:
        b=Path(temp)
        funcs=req.validate(a.original)
        orig=[req.oracle(b,funcs,opt) for opt in ('O0','O2')]
        geo.validate(a.original/'blkdev.h')
        objs=[b/'caller1.o',b/'caller2.o',b/'provider1.o',b/'provider2.o']
        for obj,source in zip(objs,(cs,cs,ps,ps)):compile(compiler,source,obj)
        assert objs[0].read_bytes()==objs[1].read_bytes()
        assert objs[2].read_bytes()==objs[3].read_bytes()
        undef=geo.run(['nm','-u',objs[0]]).decode().split()
        assert undef==['U',PROVSYM,'U',FACTOR]
        assert not geo.run(['nm','-u',objs[2]]).strip()
        relocation=geo.run(['readelf','-Wr',objs[0]]).decode()
        assert relocation.count(PROVSYM)==1 and relocation.count(FACTOR)==1 and relocation.count('R_X86_64_PLT32')==2
        paths=[b/'direct.so',b/'reverse.so']
        f,g,h=link(paths[0],objs[0],objs[2])
        f2,g2,h2=link(paths[1],objs[3],objs[1])
        standalone,_=req.native(b,compiler,req.SRC.read_bytes(),'standalone')
        # Same provider type, wrong symbol: reject at link without running.
        wrong_name=ps.replace(PROVSYM.encode(),b'native_linux_blk_boundaries_wrong_v1')
        wrongobj=b/'wrong-name.o';compile(compiler,wrong_name,wrongobj)
        assert_link_refusal(b/'missing.so',objs[0])
        assert_link_refusal(b/'wrong.so',objs[0],wrongobj)
        # Deliberately mismatched typed import/call result is a compile refusal.
        badtype=cs.replace(PROVSYM.encode()+b'(u64,u64) -> (u64)',PROVSYM.encode()+b'(u64,u64) -> (u32)')
        assert badtype!=cs
        compilebad=S.run([str(compiler)],input=badtype,env={'PATH':''},capture_output=True)
        assert compilebad.returncode!=0
        provider_checks=0
        nums=[0,1,2,3,5,7,9,511,512,513,U32,U32-1,1<<32,U64]
        for c in nums:
            for b0 in nums:
                want=ERR if max(c,b0)>U32 else int(not c or not b0 or max(c,b0)%min(c,b0)==0)
                assert g(c,b0)==want and g2(c,b0)==want
                provider_checks+=1
            if c>U32:want=ERR
            elif c==0:want=0
            else:
                want=1
                while c%(want*2)==0:want*=2
            assert h(c)==want and h2(c)==want
            provider_checks+=1
        rows=[]
        for tc in (0,1,3,7,8,9,16,1023,8388607,8388608,8388609,U32):
            for bb in (0,1,511,512,1024,4096,65536,U32):
                for start in (0,1,2,7,8,9,U64):
                    for feature in (0,1):
                        for bmin,bmax in ((0,0),(1,1),(512,4096),(4096,512),(65536,U32)):
                            for tm,tmin,tmax,tb in ((U32,0,0,0),(65536,512,4096,bb),(65536,512,4096,0)):
                                rows.append((start,tc,tm,tmin,tmax,tb,65536,bmin,bmax,bb,feature))
        rng=random.Random(0x57AC)
        for k in range(12000):
            tc=rng.randrange(1<<32);bb=rng.randrange(1<<32)
            rows.append((0 if k%3 else rng.randrange(1<<64),tc,U32 if k%2 else rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),bb,rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),bb,1))
        d=H.sha256();head_calls=0;factor_calls=0;zero_results=0
        for k,row in enumerate(rows):
            result=req.model(*row)
            for c in orig:assert req.cref(c,row)==result
            for fn in (f,f2,standalone):assert req.call(fn,row,skew=k%8)==(0,result)
            s0,tc,tm,tmin,tmax,tb,bm,bmin,bmax,bb,feature=row
            eligible=feature and bmin and not s0&(((max(bmin,bb)//512)-1)&U64)
            if eligible and tm==U32:head_calls+=1
            if eligible and tc:
                compatible=not (tc and bb//512 and max(tc,bb//512)%min(tc,bb//512)) if tm==U32 else (tb==bb and tmin<=bmax and tmax>=bmin)
                if compatible:factor_calls+=1
            if result==(0,0,0,0):zero_results+=1
            d.update(struct.pack('<15Q',*row,*result))
        # Separate wrong numerical provider controls for each exported
        # symbol, keeping both typed names and successful ordinary link.
        mutations=[
            ('boundary',b'r:u64 = call(cc,cb) {"function":"provider_divides"}',b'r:u64 = const() {"value":0}',(0,8,U32,0,0,0,65536,512,4096,4096,1)),
            ('factor',b'result:u64 = bit.and(cv,neg)',b'result:u64 = bit.or(cv,neg)',(0,3,U32,0,0,0,65536,512,4096,0,1))]
        detected=[]
        for label,old,new,witness in mutations:
            assert ps.count(old)==1
            mutobj=b/(label+'-wrong-value.o');compile(compiler,ps.replace(old,new),mutobj)
            bad,_,_=link(b/(label+'-wrong-value.so'),objs[0],mutobj)
            assert req.call(bad,witness)!=(0,req.model(*witness)),label
            bypass=(0,8,U32,0,0,0,65536,512,4096,0,0)
            assert req.call(bad,bypass)==(0,req.model(*bypass))
            detected.append(label)
        refusals=0
        invalid=[(0,1<<32,0,0,0,0,0,0,0,0,0),(0,1,0,0,0,0,0,0,0,0,2)]
        for fn in (f,f2):
            for row in invalid:
                assert req.call(fn,row)==(ERR,None)
                assert req.call(fn,row,il=87)==(ERR,None)
                refusals+=2
        receipt={'status':'PASS','scope':'ordinary native HIA direct typed copied stack-limit relocations',
          'caller_source_sha256':sha(cs),'provider_source_sha256':sha(ps),'compiler_sha256':geo.PIN,
          'caller_object_sha256':sha(objs[0].read_bytes()),'provider_object_sha256':sha(objs[2].read_bytes()),
          'caller_actual_external_relocations':['R_X86_64_PLT32','R_X86_64_PLT32'],'caller_external_symbols':[PROVSYM,FACTOR],
          'linked_forward_sha256':sha(paths[0].read_bytes()),'linked_reverse_sha256':sha(paths[1].read_bytes()),
          'cold_objects_identical':True,'comparison_rows':len(rows),'boundary_provider_selected_rows':head_calls,'factor_provider_selected_rows':factor_calls,
          'source_zero_output_rows':zero_results,'provider_direct_domain_checks':provider_checks,
          'missing_provider_link_refused':True,'wrong_symbol_link_refused':True,'typed_import_mismatch_compile_refused':True,
          'same_symbol_wrong_semantic_provider_detected':detected,'wrong_provider_unsupported_bypass_preserved':True,
          'adapter_no_write_refusals':refusals,'transcript_sha256':d.hexdigest(),
          'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
