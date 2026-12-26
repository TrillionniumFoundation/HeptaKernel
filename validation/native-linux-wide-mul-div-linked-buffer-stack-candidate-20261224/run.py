#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Canonical shared wide-product direct reuse in verified wide divide numerical provider."""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct
import subprocess as S
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tests"))
import test_linux_wide_mul_div_v1_native as old
from test_linux_int_pow_v1_native import sha,run,PIN,ERR

ROOT=Path(__file__).resolve().parents[2]
OLD_PROVIDER=ROOT/'src/linux_wide_mul_div_linked_scalar_v1.hepta'
PROVIDER=Path(__file__).with_name('scalar.hepta')
OLD_ADAPTER=ROOT/'src/linux_wide_mul_div_linked_values_v1.hepta'
ADAPTER=Path(__file__).with_name('candidate.hepta')
LOCK=ROOT/'compatibility/native-linux-wide-mul-div-linked-v1-closure-lock.json'
G='native_linux_mul_u64_add_u64_div_u64_generic_linked_v1'
F='native_linux_mul_u64_add_u64_div_u64_fit_linked_v1'
Q='native_linux_mul_u64_u64_div_u64_linked_v1'
L='native_linux_wide_product_low_v1';H='native_linux_wide_product_high_v1'
U64=(1<<64)-1

def verify_lock():
    lock=json.loads(LOCK.read_text())
    for key in ('prior_provider','prior_adapter','dependency'):
        item=lock[key];b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    for mode,path in [('provider',OLD_PROVIDER),('adapter',OLD_ADAPTER)]:
        assert run([sys.executable,ROOT/'tools/author_linux_wide_mul_div_linked_v1.py',mode])==path.read_bytes()
    return lock

def corpus():
    rng=random.Random(0x128D1)
    corners=[0,1,2,3,(1<<32)-1,1<<32,(1<<32)+1,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
    rows=[r for r in itertools.product(corners,repeat=4) if r[3]]
    rows.extend((rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.randrange(1,U64+1)) for _ in range(25000))
    for _ in range(5000):
        a,b,c=(rng.getrandbits(64) for _ in range(3))
        hi=(a*b+c)>>64
        rows.extend((a,b,c,d) for d in (hi-1,hi,hi+1,U64) if 1<=d<=U64)
    rows.extend((rng.getrandbits(64),rng.getrandbits(64),0,rng.randrange(1,U64+1)) for _ in range(12000))
    rows.extend([(U64,1,0,1),(U64,U64,U64,U64),(U64,U64,0,U64),(U64,1,1,2),(1<<63,2,0,3),(2,3,U64,5)])
    return rows

def make_obj(compiler,source,obj):
    obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    lib=C.CDLL(str(path));g=getattr(lib,G);f=getattr(lib,F);q=getattr(lib,Q);a=lib.native_linux_wide_mul_div_linked_values_v1
    g.argtypes=[C.c_uint64]*4;g.restype=C.c_uint64
    f.argtypes=[C.c_uint64]*4;f.restype=C.c_bool
    q.argtypes=[C.c_uint64]*3;q.restype=C.c_uint64
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return g,f,q,a

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock=verify_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);ps=PROVIDER.read_bytes();ad=ADAPTER.read_bytes();shared=(ROOT/lock['dependency']['path']).read_bytes()
        objs=[td/f'{n}.o' for n in ('product','provider','adapter')]
        cold=[td/f'{n}_cold.o' for n in ('product','provider','adapter')]
        for raw,obj,repeat in zip([shared,ps,ad],objs,cold):
            make_obj(compiler,raw,obj);make_obj(compiler,raw,repeat);assert obj.read_bytes()==repeat.read_bytes()
        assert sha(objs[0].read_bytes())==lock['dependency']['object_sha256']
        assert set(run(['nm','-u',objs[1]]).decode().split()[1::2])=={L,H}
        assert set(run(['nm','-u',objs[2]]).decode().split()[1::2])=={G,F}
        rel1=run(['readelf','-Wr',objs[1]]).decode();rel2=run(['readelf','-Wr',objs[2]]).decode()
        assert rel1.count('R_X86_64_PLT32')==3 and rel1.count(H)==2 and rel1.count(L)==1
        assert rel2.count('R_X86_64_PLT32')==2 and rel2.count(G)==1 and rel2.count(F)==1
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(s,*objs),link(s2,*cold),link(s3,*reversed(cold))]
        assert s.read_bytes()==s2.read_bytes()
        po,ao=td/'oldp.o',td/'olda.o';make_obj(compiler,OLD_PROVIDER.read_bytes(),po);make_obj(compiler,OLD_ADAPTER.read_bytes(),ao)
        pairs.append(link(td/'old_linked.so',objs[0],po,ao))

        p0,p1=[td/f'prior_{n}.o' for n in ('provider','adapter')]
        for item,obj in [(lock['prior_provider'],p0),(lock['prior_adapter'],p1)]:
            make_obj(compiler,(ROOT/item['path']).read_bytes(),obj);assert sha(obj.read_bytes())==item['object_sha256']
        previous=old.link(td/'previous.so',p0,p1)
        refs,xrefs,profiles=old.refs(td)
        digest=hashlib.sha256();fit=over=direct=0
        for j,row in enumerate(corpus()):
            a,b,c,d=row;q=(a*b+c)//d;good=q<=U64;value=min(q,U64)
            assert all(g(*row)==value for g in refs)
            if good:
                assert all(g(*row)==q for g in xrefs)
                fit+=1
            else:over+=1
            for g,f,h,adapter in [previous,*pairs]:
                assert g(*row)==value and f(*row)==good
                if c==0:assert h(a,b,d)==value
                assert old.checked(adapter,0,*row,skew=j%8)==old.model(0,*row)
                assert old.checked(adapter,1,*row,skew=j%8)==old.model(1,*row)
            if not c:direct+=1
            digest.update(struct.pack('<6Q',*row,value,int(not good)))
        historical=json.loads((ROOT/'validation/native-linux-wide-mul-div-v1-20261224/receipt.json').read_text())
        assert digest.hexdigest()==historical['transcript_sha256']
        assert (fit,over,direct)==(historical['x86_defined_rows'],historical['generic_overflow_sentinel_rows'],historical['c_zero_direct_scalar_rows'])
        invalid=0
        for _,_,_,a in [previous,*pairs]:
            for row in [(0,1,2,3,0),(1,U64,U64,0,0),(2,1,2,3,1),(U64,1,2,3,1)]:
                assert old.checked(a,*row)==(ERR,None);invalid+=1
            for il in (0,1,8,24,39,40,41,48):
                for ol in (0,1,8,15,16,17,24,32):
                    if(il,ol)==(40,16):continue
                    assert old.checked(a,0,1,2,3,7,il,ol)==(ERR,None);invalid+=1
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing_product.so'),str(objs[1]),str(objs[2])],capture_output=True)
        assert miss.returncode!=0 and L.encode() in miss.stderr and H.encode() in miss.stderr
        missing_div=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing_wide.so'),str(objs[0]),str(objs[2])],capture_output=True)
        assert missing_div.returncode!=0 and G.encode() in missing_div.stderr and F.encode() in missing_div.stderr
        wrong=ps.replace(H.encode()+b'(u64,u64,u64)',H.encode()+b'(u64,u64,u32)')
        assert wrong!=ps and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        mutations=[
            (shared,b'carry:bool = compare.lt(added,low)',b'carry:bool = compare.lt(low,added)',0,(0,U64,1,1,2)),
            (shared,b'lo:u64 = int.add.wrap(p,c)',b'lo:u64 = int.sub.wrap(p,c)',0,(0,3,4,5,2)),
            (ps,b'reduce:bool = bool.or(carry,large)',b'reduce:bool = bool.and(carry,large)',1,(0,1<<63,2,0,3)),
            (ps,b'fits:bool = compare.lt(high,d)',b'fits:bool = compare.le(high,d)',1,(1,U64,U64,U64,U64)),
            (ad,b'allowed:bool = bool.or(fits,generic)',b'allowed:bool = bool.and(fits,generic)',2,(1,1,2,3,7)),
            (ad,b'branch qf write(qo,q,qz) write(qo,q,oneflag)',b'branch qf write(qo,q,oneflag) write(qo,q,qz)',2,(0,1,2,3,7)),
        ]
        for j,(raw,before,after,which,witness) in enumerate(mutations):
            assert raw.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,raw.replace(before,after),m)
            os=objs[:];os[which]=m
            _,_,_,a=link(td/f'm{j}.so',*os)
            assert old.checked(a,*witness)!=old.model(*witness)
        rec={'status':'PASS','scope':'ordinary generic/x86-defined wide mul divide numerical caller via independently linked canonical high/low product',
           'provider_source_sha256':sha(ps),'adapter_source_sha256':sha(ad),'compiler_sha256':PIN,
           'product_object_sha256':sha(objs[0].read_bytes()),'provider_object_sha256':sha(objs[1].read_bytes()),'adapter_object_sha256':sha(objs[2].read_bytes()),
           'prior_provider_object_sha256':sha(p0.read_bytes()),'prior_adapter_object_sha256':sha(p1.read_bytes()),
           'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
           'old_historical_transcript_byte_identical':True,'generic_comparison_rows':fit+over,'x86_defined_rows':fit,'generic_overflow_rows':over,
           'x86_mode_no_write_overflow_calls_old_and_new':over*4,'c_zero_direct_scalar_rows':direct,'other_no_write_refusal_calls':invalid,
           'original_generic_profiles':profiles,'original_x86_defined_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],
           'typed_external_relocations':{L:1,H:2,G:1,F:1},'missing_each_provider_link_refused':True,'typed_mismatch_compile_refused':True,
           'compiled_mutants_detected':len(mutations),'old_linked_provider_object_sha256':sha(po.read_bytes()),'old_linked_adapter_object_sha256':sha(ao.read_bytes()),'prior_provider_bytes':len((ROOT/lock['prior_provider']['path']).read_bytes()),
           'linked_provider_bytes':len(ps),'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
