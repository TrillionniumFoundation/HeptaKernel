#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two copied numeric cost callers share an exact ordinary div64 provider."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S
import tempfile
import test_linux_blk_iocost_values_v1_native as cost
import test_linux_blk_iocoefs_values_v1_native as coefs
import test_linux_blk_geometry_values_v1_native as geo
ROOT=Path(__file__).resolve().parents[1]
PROVSYM='native_linux_div64_u64_scalar_v1'
PIN='7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103'
OBJ='2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f'
U32=(1<<32)-1;U64=(1<<64)-1;ERR=(1<<64)-22
NAMES=('iocost','iocoefs')
MODS=(cost,coefs)
SYMS=tuple('native_linux_blk_'+n+'_direct_values_v1' for n in NAMES)
def sha(raw):return H.sha256(raw).hexdigest()
def compile(compiler,src,obj):obj.write_bytes(geo.run([str(compiler)],input=src,env={'PATH':''}))
def link(path,*objects):
    geo.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objects])
    assert '(NEEDED)' not in geo.run(['readelf','-Wd',path]).decode()
    lib=C.CDLL(str(path));out=[]
    for sym in SYMS:
        f=getattr(lib,sym);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;out.append(f)
    g=getattr(lib,PROVSYM);g.argtypes=[C.c_uint64,C.c_uint64];g.restype=C.c_uint64
    return out,g
def main():
    a=argparse.ArgumentParser()
    for n in ('compiler','provider','build','original'):a.add_argument('--'+n,type=Path,required=True)
    p=a.parse_args();compiler=p.compiler.resolve();assert sha(compiler.read_bytes())==geo.PIN
    ps=p.provider.read_bytes();assert sha(ps)==PIN
    p.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=p.build.resolve()) as tmp:
        b=Path(tmp);source=[];caller_objs=[];oracles=[];standalone=[]
        for ix,(name,mod) in enumerate(zip(NAMES,MODS)):
            sub=b/name;sub.mkdir()
            func=mod.validate(p.original);oracles.append([mod.oracle(sub,func,opt) for opt in ('O0','O2')])
            st,_=mod.native(sub,compiler,mod.SRC.read_bytes(),'standalone');standalone.append(st)
            src=(ROOT/'src'/('linux_blk_'+name+'_direct_values_v1.hepta')).read_bytes();source.append(src)
            first=sub/'cold-a.o';second=sub/'cold-b.o'
            for obj in (first,second):compile(compiler,src,obj)
            assert first.read_bytes()==second.read_bytes()
            assert geo.run(['nm','-u',first]).decode().split()==['U',PROVSYM]
            reloc=geo.run(['readelf','-Wr',first]).decode()
            assert reloc.count(PROVSYM)==1 and reloc.count('R_X86_64_PLT32')==1
            caller_objs.append(first)
            badtype=src.replace(PROVSYM.encode()+b'(u64,u64) -> (u64)',PROVSYM.encode()+b'(u64,u64) -> (u32)')
            assert badtype!=src
            assert S.run([str(compiler)],input=badtype,env={'PATH':''},capture_output=True).returncode!=0
        pobj=b/'provider1.o';pobj2=b/'provider2.o'
        for obj in (pobj,pobj2):compile(compiler,ps,obj)
        assert pobj.read_bytes()==pobj2.read_bytes() and sha(pobj.read_bytes())==OBJ
        assert not geo.run(['nm','-u',pobj]).strip()
        paths=[b/'both.so',b/'reverse.so']
        f,g=link(paths[0],*caller_objs,pobj)
        f2,g2=link(paths[1],pobj2,*list(reversed(caller_objs)))
        wrong=b/'wrong-symbol.o'
        compile(compiler,ps.replace(PROVSYM.encode(),b'native_linux_div64_u64_wrong_v1'),wrong)
        for label,objects in (('missing',caller_objs),('wrong',caller_objs+[wrong])):
            r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/(label+'.so'),*objects],capture_output=True)
            assert r.returncode!=0 and PROVSYM.encode() in r.stderr
        provider_checks=0
        for n in (0,1,2,511,512,U32,1<<32,1<<63,U64):
            for div in (1,2,3,7,65535,65536,U32,1<<32,1<<63,U64):
                want=n//div;assert g(n,div)==want and g2(n,div)==want;provider_checks+=1
        edge=[0,1,2,65534,65535,65536,65537,1<<31,U32,1<<32,(1<<48)-1,1<<48,1<<63,U64-1,U64]
        weights=[1,2,3,7,65535,65536,65537,U32-1,U32]
        rows0=[(a,c,w) for a in edge for c in edge for w in weights]
        rows0.extend((k,65536-k,k) for k in range(1,65536))
        rng=random.Random(0x10C057)
        for _ in range(10000):rows0.append((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1,1<<32)))
        edge=[0,1,2,4095,4096,4097,65536,1<<31,U32,1<<32,1<<37,U64-4096,U64-4095,U64-1,U64]
        rows1=[]
        for bps in edge:
            for seq in edge:
                for rand in edge:
                    for op in (0,1,9,0x80000001):rows1.append((bps,seq,rand,rand,bps,seq,65535,op))
        rng=random.Random(0xC0EF)
        for _ in range(12000):
            rows1.append((*[rng.choice([0,rng.randrange(1<<64),rng.randrange(1<<40)]) for _ in range(6)],rng.randrange(1<<16),rng.randrange(1<<32)))
        transcripts=[]
        for ix,(mod,rows) in enumerate(zip(MODS,(rows0,rows1))):
            d=H.sha256()
            for k,row in enumerate(rows):
                result=mod.model(*row)
                assert all(mod.cref(c,row)==result for c in oracles[ix])
                for fn in (f[ix],f2[ix],standalone[ix]):assert mod.call(fn,row,skew=k%8)==(0,result)
                d.update(struct.pack('<'+'Q'*(len(row)+len(result)),*row,*result))
            transcripts.append(d.hexdigest())
        # Wrong same-name typed scalar provider is a numerical counterexample.
        needle=b'q:u64 = int.div.checked(n,d)'
        assert ps.count(needle)>=1
        badsource=ps.replace(needle,b'q:u64 = int.add.wrap(n,d)',1)
        badobj=b/'bad-value.o';compile(compiler,badsource,badobj)
        bad,_=link(b/'bad-value.so',*caller_objs,badobj)
        witness0=(1,65536,3);witness1=(4096,1,1,4096,1,1,8,0)
        for ix,(mod,row) in enumerate(zip(MODS,(witness0,witness1))):
            assert mod.call(bad[ix],row)!=(0,mod.model(*row))
        # Explicit guard: original zero coefficient inputs skip all divides.
        assert coefs.call(bad[1],(0,0,0,0,0,0,0,0))==(0,coefs.model(0,0,0,0,0,0,0,0))
        refusals=0
        for funcs in (f,f2,bad):
            for row in ((0,0,0),(0,0,1<<32)):
                assert cost.call(funcs[0],row)==(ERR,None);refusals+=1
            assert coefs.call(funcs[1],(0,0,0,0,0,0,1<<16,0))==(ERR,None);refusals+=1
        receipt={'status':'PASS','scope':'ordinary native HIA copied cost callers sharing exact canonical div64 provider',
          'compiler_sha256':geo.PIN,'provider_repository_commit':'295ae1c1adec44decc355b1ed949c70a980ae798','provider_repository_blob':'cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61',
          'provider_source_sha256':PIN,'provider_object_sha256':OBJ,'caller_source_sha256':dict(zip(NAMES,map(sha,source))),
          'caller_object_sha256':{name:sha(obj.read_bytes()) for name,obj in zip(NAMES,caller_objs)},
          'caller_external_symbol':PROVSYM,'actual_relocations':2,
          'comparison_rows':dict(zip(NAMES,(len(rows0),len(rows1)))),'transcript_sha256':dict(zip(NAMES,transcripts)),
          'provider_direct_nonzero_domain_checks':provider_checks,'cold_objects_identical':True,'linked_forward_sha256':sha(paths[0].read_bytes()),'linked_reverse_sha256':sha(paths[1].read_bytes()),
          'missing_provider_link_refused':True,'wrong_symbol_link_refused':True,'typed_import_mismatch_compile_refused':2,
          'same_symbol_wrong_semantics_both_callers_detected':True,'zero_inputs_no_division_path_preserved':True,
          'adapter_no_write_refusals_including_zero_weight':refusals,'live_block_devices_accessed':0,'production_integration':False}
    (p.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
