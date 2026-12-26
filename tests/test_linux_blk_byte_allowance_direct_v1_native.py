#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied byte allowance through exact canonical log2/bit/wide arithmetic chain."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S
from pathlib import Path
import test_linux_blk_byte_allowance_v1_native as ref
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_blk_byte_allowance_direct_v1.hepta'
LOG='native_linux_ilog2_u64_fallback_v1'
LITERAL='native_linux_ilog2_literal_value_v1'
WIDE=ref.PROV
FLS32='native_linux_fls32_v1'
FLS64='native_linux_fls64_v1'
LSHA='d27945ebff1a816d2c6949fa53c0400d9aa4dd71e65d18cee7fba6930619a2e3'
LOSHA='505a0123eaf1cfa4bb7b9b9b0d30147314af853ccae3cc8d4cac4ef97a16c003'
BSHA='e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844'
BOSHA='940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'
OLDOBJ='5cae66053b538d6465a1cc7f4cd430bac1a615dac7157215d4e4763b2ef6a9bc'
OLDTRANSCRIPT='b07920b9b3bf823a8569f97f99c17c78b6eb21dd756058cec4b3fedbaffb6333'
MAX=ref.MAX;HZ=ref.HZ;sha=ref.sha;run=ref.run

def native(build,compiler,source,label,log,bit,wide,reverse=False):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert {x.split()[-1] for x in run(['nm','-u',obj]).decode().splitlines()}=={LOG,LITERAL,WIDE}
    rel=run(['readelf','-Wr',obj]).decode()
    assert rel.count('R_X86_64_PLT32')==4 and rel.count(LOG)==2 and rel.count(LITERAL)==rel.count(WIDE)==1
    so=obj.with_suffix('.so');objects=[obj,log,bit,wide]
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(objects[::-1] if reverse else objects)])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_byte_allowance_direct_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original','log-provider','bit-provider','wide-provider'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve()
    assert sha(comp.read_bytes())==ref.PIN
    source=SRC.read_bytes();ls=a.log_provider.read_bytes();bs=a.bit_provider.read_bytes();ws=a.wide_provider.read_bytes()
    assert sha(ls)==LSHA and sha(bs)==BSHA and sha(ws)==ref.PSHA
    lp=build/'log.o';lp2=build/'log2.o';bp=build/'bit.o';bp2=build/'bit2.o';wp=build/'wide.o';wp2=build/'wide2.o'
    for data,pair,want in ((ls,(lp,lp2),LOSHA),(bs,(bp,bp2),BOSHA),(ws,(wp,wp2),ref.OSHA)):
        for path in pair:path.write_bytes(run([comp],input=data,env={'PATH':''}))
        assert pair[0].read_bytes()==pair[1].read_bytes() and sha(pair[0].read_bytes())==want
    assert {x.split()[-1] for x in run(['nm','-u',lp]).decode().splitlines()}=={FLS32,FLS64}
    rel=run(['readelf','-Wr',lp]).decode();assert rel.count('R_X86_64_PLT32')==2 and rel.count(FLS32)==rel.count(FLS64)==1
    assert not run(['nm','-u',bp]).strip() and not run(['nm','-u',wp]).strip()
    f,obj=native(build,comp,source,'cold-a',lp,bp,wp);g,obj2=native(build,comp,source,'cold-b',lp2,bp2,wp2,True)
    assert obj.read_bytes()==obj2.read_bytes()
    old,oldobj=ref.native(build,comp,ref.SRC.read_bytes(),'historical',wp)
    assert sha(oldobj.read_bytes())==OLDOBJ
    orig=ref.validate(a.original);cs=[ref.oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    edges=sorted({1,2,3,MAX,*[v for i in range(64) for v in ((1<<i)-1,1<<i,min(MAX,(1<<i)+1)) if v>0]})
    rows=[(b,e,h) for h in HZ for b in edges for e in edges]
    rng=random.Random(0xB17E)
    for _ in range(12000):
        h=rng.choice(HZ);rows.append((rng.randrange(1,1<<rng.randrange(1,65)),rng.randrange(1,1<<rng.randrange(1,65)),h))
    d=H.sha256();sat=0;fit=0;threshold62=0;threshold63=0
    for idx,row in enumerate(rows):
        b,e,h=row;expected=ref.model(*row)
        assert all(c[h](b,e)==expected for c in cs)
        assert ref.call(f,row,skew=idx%8)==ref.call(g,row,skew=idx%8)==ref.call(old,row,skew=idx%8)==(0,expected)
        d.update(struct.pack('<4Q',*row,expected));gap=b.bit_length()+e.bit_length()-h.bit_length()-1
        sat+=gap>62;fit+=gap<=62 and b*e>MAX;threshold62+=gap==62;threshold63+=gap==63
    assert d.hexdigest()==OLDTRANSCRIPT
    shapes=0
    for row in ((1,100,100),(MAX,MAX,1000)):
        for il in (0,1,23,24,25,64):
            for ol in (0,1,7,8,9,32):
                if (il,ol)!=(24,8):assert ref.call(f,row,il,ol,(il+ol)%8)==(ref.ERR,None);shapes+=1
    invalid=[(0,1,100),(1,0,100),(0,0,250)]+[(1,1,h) for h in (0,1,99,101,256,299,301,999,1001,MAX)]
    for i,row in enumerate(invalid):assert ref.call(f,row,skew=i%8)==(ref.ERR,None)
    for label,providers,sym in (('log',[bp,wp],LOG),('bit',[lp,wp],FLS64),('wide',[lp,bp],WIDE)):
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',build/(label+'-missing.so'),obj,*providers],capture_output=True)
        assert miss.returncode!=0 and sym.encode() in miss.stderr
    start=ls.index(b'fn native_linux_ilog2_u64_fallback_v1(')
    oldlog=b'r:i32 = int.sub.wrap(loc32,one)';left=ls[:start];right=ls[start:];assert right.count(oldlog)>=1
    badlog=build/'bad-log-provider.o';badlog.write_bytes(run([comp],input=left+right.replace(oldlog,b'r:i32 = int.add.wrap(loc32,one)',1),env={'PATH':''}))
    start=bs.index(b'fn native_linux_fls64_v1(');oldbit=b'initial_index:u64 = const() {"value":1}'
    left=bs[:start];right=bs[start:];assert right.count(oldbit)>=1
    badbit=build/'bad-bit-provider.o';badbit.write_bytes(run([comp],input=left+right.replace(oldbit,b'initial_index:u64 = const() {"value":2}',1),env={'PATH':''}))
    oldwide=b'q:u64 = call(a,b,zero,d) {"function":"native_linux_mul_u64_add_u64_div_u64_generic_scalar_v1"}';assert ws.count(oldwide)==1
    badwide=build/'bad-wide-provider.o';badwide.write_bytes(run([comp],input=ws.replace(oldwide,oldwide.replace(b'(a,b,zero,d)',b'(a,a,zero,d)')),env={'PATH':''}))
    guard=(1<<63,32,100)
    for label,l,b,w,row in (('wrong-log',badlog,bp,wp,guard),('wrong-bit',lp,badbit,wp,guard),('wrong-wide',lp,bp,badwide,(2,200,100))):
        wrong,_=native(build,comp,source,label,l,b,w)
        assert ref.call(wrong,row)!=(0,ref.model(*row))
        if label=='wrong-wide':assert ref.call(wrong,(MAX,MAX,100))==(0,MAX)
        assert ref.call(wrong,(0,1,100))==(ref.ERR,None)
    badtype=source.replace(b'native_linux_ilog2_u64_fallback_v1(u64) -> (i32)',b'native_linux_ilog2_u64_fallback_v1(u64) -> (u64)',1)
    refusal=S.run([comp],input=badtype,env={'PATH':''},capture_output=True);assert refusal.returncode!=0 and not refusal.stdout
    receipt={'status':'PASS','scope':'copied byte allowance through exact canonical log2/bit/wide arithmetic chain',
      'comparison_rows':len(rows),'historical_transcript_exact':True,'historical_object_sha256':OLDOBJ,'guard_saturated':sat,'wide_product_fit':fit,'threshold62':threshold62,'threshold63':threshold63,
      'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),'source_lock_sha256':sha(ref.LOCK.read_bytes()),
      'log_provider_source_sha256':LSHA,'log_provider_object_sha256':LOSHA,'log_provider_git_blob':'112f77de9e62c2da859ce146899e3e5fb95bc6e8','log_provider_repository_commit':'dda5b0f47e9d3f5f708390276fc1b3f302db1db3',
      'bit_provider_source_sha256':BSHA,'bit_provider_object_sha256':BOSHA,'bit_provider_git_blob':'f64c03a973f19778d7dfe33166de4872fdf054fc','bit_provider_repository_commit':'9f21a045f7edf197d29d37674004d01aa7546d84',
      'wide_provider_source_sha256':ref.PSHA,'wide_provider_object_sha256':ref.OSHA,'wide_provider_git_blob':'581035503b3454b8cbb5fce7a286adecbe9e0261','wide_provider_repository_commit':'87640520ff92fc8827a828fca032a6a9b5aaa3cd',
      'direct_relocations':6,'caller_relocations':4,'provider_relocations':2,'missing_provider_link_refusals':3,'wrong_same_symbol_providers_detected':3,'wrong_wide_guard_bypass_verified':True,'typed_mismatch_refused':True,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'compiler_sha256':ref.PIN,'native_cold_objects_identical':True,'upstream_full_sources_verified':True,
      'transcript_sha256':d.hexdigest(),'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
