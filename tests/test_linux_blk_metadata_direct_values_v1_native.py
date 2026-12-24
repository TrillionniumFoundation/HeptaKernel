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
import test_linux_blk_metadata_values_v1_native as req
import test_linux_blk_geometry_values_v1_native as geo

ROOT=Path(__file__).resolve().parents[1]
CALLER=ROOT/'src/linux_blk_metadata_direct_values_v1.hepta'
PROVIDER=ROOT/'src/linux_blk_metadata_intervals_scalar_v1.hepta'
CALLSYM='native_linux_blk_metadata_direct_values_v1'
PROVSYM='native_linux_blk_metadata_intervals_scalar_v1'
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
        assert relocation.count(PROVSYM)==1 and 'R_X86_64_PLT32' in relocation
        paths=[b/'direct.so',b/'reverse.so']
        f,g=link(paths[0],objs[0],objs[2])
        f2,g2=link(paths[1],objs[3],objs[1])
        standalone,_=req.native(b,compiler,req.SRC.read_bytes(),'standalone')
        # Same provider type, wrong symbol: reject at link without running.
        wrong_name=ps.replace(PROVSYM.encode(),b'native_linux_blk_metadata_intervals_wrong_v1')
        wrongobj=b/'wrong-name.o';compile(compiler,wrong_name,wrongobj)
        assert_link_refusal(b/'missing.so',objs[0])
        assert_link_refusal(b/'wrong.so',objs[0],wrongobj)
        # Deliberately mismatched typed import/call result is a compile refusal.
        badtype=cs.replace(PROVSYM.encode()+b'(u64,u64) -> (u64)',PROVSYM.encode()+b'(u64,u64) -> (u32)')
        assert badtype!=cs
        compilebad=S.run([str(compiler)],input=badtype,env={'PATH':''},capture_output=True)
        assert compilebad.returncode!=0
        provider_checks=0
        for sectors in (0,1,2,511,512,U32):
            for exp in range(256):
                want=sectors>>(exp-9) if 9<=exp<=40 else ERR
                assert g(sectors,exp)==want and g2(sectors,exp)==want
                provider_checks+=1
            for exp in (1<<32,U64):
                assert g(sectors,exp)==ERR and g2(sectors,exp)==ERR
                provider_checks+=1
        for sectors in (1<<32,U64):
            assert g(sectors,9)==ERR and g2(sectors,9)==ERR
            provider_checks+=1
        rows=[]
        values=[0,1,2,7,8,511,512,513,(1<<16)-1,1<<16,(1<<31)-1,1<<31,U32-1,U32]
        for exp in range(256):
            for sectors in values:
                for m in (0,1,7,8,9,64,128,254,255):
                    for profile in (0,1):rows.append((sectors,exp,m,profile))
        rng=random.Random(0xDA7A)
        for _ in range(10000):rows.append((rng.randrange(1<<32),rng.randrange(256),rng.randrange(256),rng.randrange(2)))
        d=H.sha256();provider_calls=0;bypass=0;undefined=0
        for k,row in enumerate(rows):
            result=req.model(*row)
            if result is None:
                for fn in (f,f2,standalone):assert req.call(fn,row,skew=k%8)==(ERR,None)
                undefined+=1;continue
            for c in orig:assert req.cref(c,row)==result
            for fn in (f,f2,standalone):assert req.call(fn,row,skew=k%8)==(0,result)
            if row[3]:provider_calls+=1
            else:bypass+=1
            d.update(struct.pack('<6Q',*row,*result))
        # Same typed name but a wrong shift result is detected only on
        # the enabled comparison profile. No real integrity setting exists.
        mutant=ps.replace(b'v:u64 = int.shr.checked(cs,shift)',b'v:u64 = int.shl.checked(cs,shift)')
        assert mutant!=ps;mutobj=b/'wrong-value.o';compile(compiler,mutant,mutobj)
        bad,_=link(b/'wrong-value.so',objs[0],mutobj)
        witness=(512,10,8,1)
        assert req.call(bad,witness)!=(0,req.model(*witness))
        bypass_witness=(512,10,8,0)
        assert req.call(bad,bypass_witness)==(0,req.model(*bypass_witness))
        refusals=0
        invalid=[(1<<32,9,1,1),(0,9,0,2)]
        for fn in (f,f2):
            for row in invalid:
                assert req.call(fn,row)==(ERR,None)
                assert req.call(fn,row,il=31)==(ERR,None)
                refusals+=2
        receipt={'status':'PASS','scope':'ordinary native HIA direct typed scalar metadata length relocation',
          'caller_source_sha256':sha(cs),'provider_source_sha256':sha(ps),'compiler_sha256':geo.PIN,
          'caller_object_sha256':sha(objs[0].read_bytes()),'provider_object_sha256':sha(objs[2].read_bytes()),
          'caller_actual_external_relocation':'R_X86_64_PLT32','caller_external_symbol':PROVSYM,
          'linked_forward_sha256':sha(paths[0].read_bytes()),'linked_reverse_sha256':sha(paths[1].read_bytes()),
          'cold_objects_identical':True,'comparison_rows':provider_calls+bypass,'provider_selected_rows':provider_calls,'undefined_shift_refusals':undefined,
          'disabled_profile_bypass_rows':bypass,'provider_direct_domain_checks':provider_checks,
          'missing_provider_link_refused':True,'wrong_symbol_link_refused':True,'typed_import_mismatch_compile_refused':True,
          'same_symbol_wrong_semantic_provider_detected':True,'wrong_provider_disabled_profile_bypass_preserved':True,
          'adapter_no_write_refusals':refusals,'transcript_sha256':d.hexdigest(),
          'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
