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
import test_linux_blk_zone_values_v1_native as req
import test_linux_blk_geometry_values_v1_native as geo

ROOT=Path(__file__).resolve().parents[1]
CALLER=ROOT/'src/linux_blk_zone_direct_values_v1.hepta'
PROVIDER=ROOT/'src/linux_blk_zone_no_scalar_v1.hepta'
CALLSYM='native_linux_blk_zone_direct_values_v1'
PROVSYM='native_linux_blk_zone_no_scalar_v1'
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
    g=getattr(lib,PROVSYM);g.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64];g.restype=C.c_uint64
    return f,g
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
        assert undef==['U',PROVSYM]
        assert not geo.run(['nm','-u',objs[2]]).strip()
        relocation=geo.run(['readelf','-Wr',objs[0]]).decode()
        assert relocation.count(PROVSYM)==2 and 'R_X86_64_PLT32' in relocation
        paths=[b/'direct.so',b/'reverse.so']
        f,g=link(paths[0],objs[0],objs[2])
        f2,g2=link(paths[1],objs[3],objs[1])
        standalone,_=req.native(b,compiler,req.SRC.read_bytes(),'standalone')
        # Same provider type, wrong symbol: reject at link without running.
        wrong_name=ps.replace(PROVSYM.encode(),b'native_linux_blk_zone_no_wrong_v1')
        wrongobj=b/'wrong-name.o';compile(compiler,wrong_name,wrongobj)
        assert_link_refusal(b/'missing.so',objs[0])
        assert_link_refusal(b/'wrong.so',objs[0],wrongobj)
        # Deliberately mismatched typed import/call result is a compile refusal.
        badtype=cs.replace(PROVSYM.encode()+b'(u64,u64,u64) -> (u64)',PROVSYM.encode()+b'(u64,u64,u64) -> (u32)')
        assert badtype!=cs
        compilebad=S.run([str(compiler)],input=badtype,env={'PATH':''},capture_output=True)
        assert compilebad.returncode!=0
        provider_checks=0
        for sector in (0,1,2,U32,U32+1,1<<63,U64):
            for chunk in (0,1,2,3,5,7,9,511,512,513,U32,U32-1):
                for active in (0,1):
                    want=ERR if active and not chunk else ((sector>>(chunk.bit_length()-1))&U32) if active else 0
                    assert g(sector,chunk,active)==want and g2(sector,chunk,active)==want
                    provider_checks+=1
            for chunk,active in ((1<<32,0),(U64,1),(1,2),(0,U64)):
                assert g(sector,chunk,active)==ERR and g2(sector,chunk,active)==ERR
                provider_checks+=1
        rows=[]
        chunks=[0,1,2,3,4,5,7,8,9,511,512,513,1<<31,U32]
        positions=[0,1,511,512,513,U32,U32+1,U64-1,U64]
        sizes=[0,1,511,512,513,4096,U32]
        for c in chunks:
            for s0 in sorted(set(positions+[max(c-1,0),c,c+1])):
                for cap in sorted(set([0,1,s0,(s0+c)&U64,(s0+c+1)&U64,U64])):
                    for size in sizes:
                        for zoned in (0,1):
                            if c or not zoned:rows.append((s0,c,cap,13,7,size,zoned))
        rng=random.Random(0x20AE)
        for _ in range(15000):
            rows.append((rng.randrange(1<<64),rng.randrange(1,1<<32),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(2)))
        d=H.sha256();two_calls=0;one_call=0
        for k,row in enumerate(rows):
            result=req.model(*row)
            for c in orig:assert req.cref(c,row)==result
            for fn in (f,f2,standalone):assert req.call(fn,row,skew=k%8)==(0,result)
            if row[5]//512:two_calls+=1
            else:one_call+=1
            d.update(struct.pack('<10Q',*row,*result))
        # Incorrect same-symbol provider is exposed by actual nonzero
        # zone arithmetic; inactive feature branch remains independent.
        mutant=ps.replace(b'narrow:u64 = bit.and(wide,mask)',b'narrow:u64 = bit.or(wide,mask)')
        assert mutant!=ps;mutobj=b/'wrong-value.o';compile(compiler,mutant,mutobj)
        bad,_=link(b/'wrong-value.so',objs[0],mutobj)
        witness=(0,512,4096,512,128,512,1)
        assert req.call(bad,witness)!=(0,req.model(*witness))
        inactive=(0,512,4096,512,128,512,0)
        assert req.call(bad,inactive)==(0,req.model(*inactive))
        refusals=0
        invalid=[(0,0,0,0,0,0,1),(0,1,0,0,0,0,2)]
        for fn in (f,f2):
            for row in invalid:
                assert req.call(fn,row)==(ERR,None)
                assert req.call(fn,row,il=55)==(ERR,None)
                refusals+=2
        receipt={'status':'PASS','scope':'ordinary native HIA direct typed scalar zone geometry relocation',
          'caller_source_sha256':sha(cs),'provider_source_sha256':sha(ps),'compiler_sha256':geo.PIN,
          'caller_object_sha256':sha(objs[0].read_bytes()),'provider_object_sha256':sha(objs[2].read_bytes()),
          'caller_actual_external_relocations':['R_X86_64_PLT32','R_X86_64_PLT32'],'caller_external_symbol':PROVSYM,
          'linked_forward_sha256':sha(paths[0].read_bytes()),'linked_reverse_sha256':sha(paths[1].read_bytes()),
          'cold_objects_identical':True,'comparison_rows':len(rows),'two_provider_call_rows':two_calls,
          'one_provider_call_rows':one_call,'provider_direct_domain_checks':provider_checks,
          'missing_provider_link_refused':True,'wrong_symbol_link_refused':True,'typed_import_mismatch_compile_refused':True,
          'same_symbol_wrong_semantic_provider_detected':True,'wrong_provider_inactive_path_unaffected':True,
          'adapter_no_write_refusals':refusals,'transcript_sha256':d.hexdigest(),
          'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
