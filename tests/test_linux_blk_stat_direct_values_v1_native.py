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
import test_linux_blk_stat_values_v1_native as req
import test_linux_blk_geometry_values_v1_native as geo

ROOT=Path(__file__).resolve().parents[1]
CALLER=ROOT/'src/linux_blk_stat_direct_values_v1.hepta'
CALLSYM='native_linux_blk_stat_direct_values_v1'
PROVSYM='native_linux_div_u64_scalar_v1'
PROVIDER_SHA='726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3'
OBJECT_SHA='a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b'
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
    g=getattr(lib,PROVSYM);g.argtypes=[C.c_uint64,C.c_uint32];g.restype=C.c_uint64
    return f,g
def assert_link_refusal(path,*objs):
    r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs],capture_output=True)
    assert r.returncode!=0 and PROVSYM.encode() in r.stderr
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',required=True,type=Path);p.add_argument('--build',required=True,type=Path)
    p.add_argument('--original',required=True,type=Path)
    p.add_argument('--provider',required=True,type=Path)
    a=p.parse_args();compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==geo.PIN
    a.build.mkdir(parents=True,exist_ok=True)
    cs=CALLER.read_bytes();ps=a.provider.read_bytes();assert sha(ps)==PROVIDER_SHA
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as temp:
        b=Path(temp)
        funcs=req.validate(a.original)
        orig=[req.oracle(b,funcs,opt) for opt in ('O0','O2')]
        objs=[b/'caller1.o',b/'caller2.o',b/'provider1.o',b/'provider2.o']
        for obj,source in zip(objs,(cs,cs,ps,ps)):compile(compiler,source,obj)
        assert objs[0].read_bytes()==objs[1].read_bytes()
        assert objs[2].read_bytes()==objs[3].read_bytes()
        assert sha(objs[2].read_bytes())==OBJECT_SHA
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
        wrong_name=ps.replace(PROVSYM.encode(),b'native_linux_div_u64_wrong_v1')
        wrongobj=b/'wrong-name.o';compile(compiler,wrong_name,wrongobj)
        assert_link_refusal(b/'missing.so',objs[0])
        assert_link_refusal(b/'wrong.so',objs[0],wrongobj)
        # Deliberately mismatched typed import/call result is a compile refusal.
        badtype=cs.replace(PROVSYM.encode()+b'(u64,u32) -> (u64)',PROVSYM.encode()+b'(u64,u32) -> (u32)')
        assert badtype!=cs
        compilebad=S.run([str(compiler)],input=badtype,env={'PATH':''},capture_output=True)
        assert compilebad.returncode!=0
        provider_checks=0
        for n in (0,1,2,511,512,U32,1<<32,1<<63,U64):
            for divisor in (1,2,3,7,65535,65536,U32):
                want=n//divisor
                assert g(n,divisor)==want and g2(n,divisor)==want
                provider_checks+=1
        rows=[]
        edge=[0,1,2,7,8,511,512,U32-1,U32,1<<32,1<<63,U64-1,U64]
        counts=[0,1,2,7,8,(1<<31)-1,1<<31,U32-1,U32]
        for count in counts:
            for scount in counts:
                for mean in edge:
                    for sb in edge:rows.append((2,mean,10,100,count,U64,123,5,101,scount,sb,0))
        for mode in (0,1):
            for count in counts:
                for batch in edge:
                    for val in edge:rows.append((mode,123,50,100,count,batch,321,5,101,10,0,val))
        rng=random.Random(0x57A7)
        for _ in range(15000):
            rows.append((rng.randrange(3),*[rng.randrange(1<<64) for _ in range(3)],rng.randrange(1<<32),*[rng.randrange(1<<64) for _ in range(4)],rng.randrange(1<<32),*[rng.randrange(1<<64) for _ in range(2)]))
        d=H.sha256();provider_calls=0;bypass=0;zero_total_guard=0
        for k,row in enumerate(rows):
            result=req.model(*row)
            for c in orig:assert req.cref(c,row)==result
            for fn in (f,f2,standalone):assert req.call(fn,row,skew=k%8)==(0,result)
            if row[0]==2 and ((row[4]+row[9])&U32)>row[4]:provider_calls+=1
            else:bypass+=1
            zero_total_guard+=int(row[0]==2 and ((row[4]+row[9])&U32)==0)
            d.update(struct.pack('<17Q',*row,*result))
        # Actual same-name typed provider mutation, keep remainder helper intact.
        needle=b'q:u64 = int.div.checked(dividend,d)'
        assert ps.count(needle)==2
        mutant=ps.replace(needle,b'q:u64 = int.add.wrap(dividend,d)',1)
        mutobj=b/'wrong-value.o';compile(compiler,mutant,mutobj)
        bad,_=link(b/'wrong-value.so',objs[0],mutobj)
        witness=(2,7,1,8,5,9,99,0,10,2,12,0)
        assert req.call(bad,witness)!=(0,req.model(*witness))
        assert zero_total_guard>0
        for row in ((0,*witness[1:]),(1,*witness[1:]),(2,7,1,8,U32,9,99,0,10,1,12,0),(2,7,1,8,0,9,99,0,10,0,12,0)):
            assert req.call(bad,row)==(0,req.model(*row))
        refusals=0
        invalid=[(3,*witness[1:]),(2,7,1,8,1<<32,9,99,0,10,2,12,0)]
        for fn in (f,f2):
            for row in invalid:
                assert req.call(fn,row)==(ERR,None)
                assert req.call(fn,row,il=95)==(ERR,None)
                refusals+=2
        receipt={'status':'PASS','scope':'ordinary native HIA direct typed stats importer and shared math provider',
          'caller_source_sha256':sha(cs),'provider_repository_commit':'ef8a05240f1408792324d1036584e69fb1ed2fb1','provider_repository_blob':'b7726b81864d67696159e8697beb1f95e26a1c63','provider_source_sha256':sha(ps),'compiler_sha256':geo.PIN,
          'caller_object_sha256':sha(objs[0].read_bytes()),'provider_object_sha256':sha(objs[2].read_bytes()),
          'caller_actual_external_relocation':'R_X86_64_PLT32','caller_external_symbol':PROVSYM,
          'linked_forward_sha256':sha(paths[0].read_bytes()),'linked_reverse_sha256':sha(paths[1].read_bytes()),
          'cold_objects_identical':True,'comparison_rows':len(rows),'provider_selected_rows':provider_calls,'zero_total_original_guard_rows':zero_total_guard,
          'init_add_or_wrapped_count_bypass_rows':bypass,'provider_direct_domain_checks':provider_checks,
          'missing_provider_link_refused':True,'wrong_symbol_link_refused':True,'typed_import_mismatch_compile_refused':True,
          'same_symbol_wrong_semantic_provider_detected':True,'wrong_provider_no_division_paths_preserved':True,
          'adapter_no_write_refusals':refusals,'transcript_sha256':d.hexdigest(),
          'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
