#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original copied block size calculation through exact remote math/bit typed providers."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S
from pathlib import Path
import test_linux_blk_atomic_geometry_v1_native as ref
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_blk_atomic_geometry_direct_v1.hepta'
LOG='native_linux_order_base_2_v1'
FLS32='native_linux_fls32_v1'
FLS64='native_linux_fls64_v1'
LSHA='d27945ebff1a816d2c6949fa53c0400d9aa4dd71e65d18cee7fba6930619a2e3'
LOSHA='505a0123eaf1cfa4bb7b9b9b0d30147314af853ccae3cc8d4cac4ef97a16c003'
BSHA='e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844'
BOSHA='940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'
OLDOBJ='28620ab2d8cc01046a1aa945556b28257072d036b0d4b1f06cde0d0d9063c8e7'
OLDTRANSCRIPT='63833838b7fd2e34c9514b6451b73cc4ddf4d021571780c3da7dccfae71498bf'
U32=ref.U32
sha=ref.sha
run=ref.run

def native(build,compiler,source,label,log,bit,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',LOG]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(LOG)==1
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([bit,log,obj] if reverse else [obj,log,bit])])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_atomic_geometry_direct_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj

def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original','log-provider','bit-provider'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve()
    assert sha(comp.read_bytes())==ref.PIN
    source=SRC.read_bytes();ls=a.log_provider.read_bytes();bs=a.bit_provider.read_bytes()
    assert sha(ls)==LSHA and sha(bs)==BSHA
    lp=build/'log.o';lp2=build/'log2.o';bp=build/'bit.o';bp2=build/'bit2.o'
    for data,pair,want in ((ls,(lp,lp2),LOSHA),(bs,(bp,bp2),BOSHA)):
        for path in pair:path.write_bytes(run([comp],input=data,env={'PATH':''}))
        assert pair[0].read_bytes()==pair[1].read_bytes() and sha(pair[0].read_bytes())==want
    assert {x.split()[-1] for x in run(['nm','-u',lp]).decode().splitlines()}=={FLS32,FLS64}
    rel=run(['readelf','-Wr',lp]).decode();assert rel.count('R_X86_64_PLT32')==2 and rel.count(FLS32)==rel.count(FLS64)==1
    assert not run(['nm','-u',bp]).strip()
    f,obj=native(build,comp,source,'cold-a',lp,bp);g,obj2=native(build,comp,source,'cold-b',lp2,bp2,True)
    assert obj.read_bytes()==obj2.read_bytes()
    original_native,oldobj=ref.native(build,comp,ref.SRC.read_bytes(),'previous-independent')
    assert sha(oldobj.read_bytes())==OLDOBJ
    orig=ref.validate(a.original)
    cs=[ref.oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    sz=sorted({257,511,512,513,1023,1024,1025,U32,*[v for i in range(9,32) for v in ((1<<i)-1,1<<i,(1<<i)+1,min(U32,(1<<i)+511),min(U32,(1<<i)+512))]})
    ext=(0,1,2,7,511,512,513,(1<<23)-1,1<<23,(1<<23)+1,U32-1,U32)
    rows=[(s,lo,hi,b,m) for s in sz for lo,hi in ((0,0),(1,U32),(U32,1)) for b in ext for m in ext]
    rng=random.Random(0xC011);rows.extend(tuple([rng.randrange(257,1<<32)]+[rng.randrange(1<<32) for _ in range(4)]) for _ in range(12000))
    digest=H.sha256();bypass=0;selected=0
    for i,row in enumerate(rows):
        expected=ref.model(*row)
        assert all(ref.cref(c,row)==expected for c in cs)
        assert ref.call(f,row,skew=i%8)==ref.call(g,row,skew=i%8)==ref.call(original_native,row,skew=i%8)==(0,expected)
        digest.update(struct.pack('<10Q',*row,*expected))
        bypass+=row[0]//512<=1;selected+=row[0]//512>1
    assert digest.hexdigest()==OLDTRANSCRIPT
    base=(4096,1,2,1,2);shapes=0
    for row in (base,(U32,U32,U32,U32,U32)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(40,40):
                    assert ref.call(f,row,il,ol,(il+ol)%8)==(ref.ERR,None);shapes+=1
    invalid=[(v,1,2,3,4) for v in (0,1,255,256,1<<32,(1<<64)-1)]
    for j in range(1,5):
        for v in (1<<32,(1<<64)-1):
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for i,row in enumerate(invalid):assert ref.call(f,row,skew=i%8)==(ref.ERR,None)
    for label,provider,sym in (('log',bp,LOG),('bit',lp,FLS64)):
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/(label+'-missing.so'),obj,provider],capture_output=True)
        assert miss.returncode!=0 and sym.encode() in miss.stderr
    old=b'ceil:i32 = int.add.wrap(floor,one32)';assert ls.count(old)==1
    badlog=build/'bad-log-provider.o';badlog.write_bytes(run([comp],input=ls.replace(old,b'ceil:i32 = int.sub.wrap(floor,one32)'),env={'PATH':''}))
    start=bs.index(b'fn native_linux_fls64_v1(');before=bs[:start];after=bs[start:]
    oldbit=b'initial_index:u64 = const() {"value":1}';assert after.count(oldbit)>=1
    badbit=build/'bad-bit-provider.o';badbit.write_bytes(run([comp],input=before+after.replace(oldbit,b'initial_index:u64 = const() {"value":2}',1),env={'PATH':''}))
    for label,l,b in (('wrong-log',badlog,bp),('wrong-bit',lp,badbit)):
        wrong,_=native(build,comp,source,label,l,b)
        assert ref.call(wrong,base)!=(0,ref.model(*base))
        bypassrow=(1023,1,2,3,4);assert ref.call(wrong,bypassrow)==(0,ref.model(*bypassrow))
    wrongtype=source.replace(b'(u64) -> (i32)',b'(u64) -> (u64)',1)
    refusal=S.run([comp],input=wrongtype,env={'PATH':''},capture_output=True);assert refusal.returncode!=0 and not refusal.stdout
    receipt={'status':'PASS','scope':'copied block size numeric order through exact canonical typed provider chain',
             'comparison_rows':len(rows),'historical_comparison_transcript_exact':True,'historical_object_sha256':OLDOBJ,
             'original_profiles':['O0','O2','O2-UBSan'],'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
             'log_provider_source_sha256':LSHA,'log_provider_object_sha256':LOSHA,'log_provider_repository_commit':'dda5b0f47e9d3f5f708390276fc1b3f302db1db3','log_provider_git_blob':'112f77de9e62c2da859ce146899e3e5fb95bc6e8',
             'bit_provider_source_sha256':BSHA,'bit_provider_object_sha256':BOSHA,'bit_provider_repository_commit':'9f21a045f7edf197d29d37674004d01aa7546d84','bit_provider_git_blob':'f64c03a973f19778d7dfe33166de4872fdf054fc',
             'direct_relocations':3,'caller_relocations':1,'provider_relocations':2,'missing_provider_link_refusals':2,
             'wrong_same_symbol_providers_detected':2,'wrong_provider_small_input_bypass_verified':True,'typed_mismatch_refused':True,'small_unit_rows':bypass,'fls_selected_rows':selected,
             'shape_refusals':shapes,'domain_refusals':len(invalid),'native_cold_objects_identical':True,
             'compiler_sha256':ref.PIN,'source_lock_sha256':sha(ref.LOCK.read_bytes()),'upstream_full_sources_verified':True,
             'transcript_sha256':digest.hexdigest(),'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
