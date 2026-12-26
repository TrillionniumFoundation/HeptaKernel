#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed scalar shared copied mask arithmetic, no actual device or features."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_zone_offset_v1_native as ref
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/linux_blk_zone_mask_direct_v1.hepta';PROV=ROOT/'src/linux_blk_zone_mask_scalar_v1.hepta';U32,U64=(1<<32)-1,(1<<64)-1
OLD='cbbd02ddd4ab74893185a26c761586e6e93553f8878e6e5bb611032ce774827a';TRANSCRIPT='2322a224987f6a4970c8ed0c588f477f218949f7048d8e884fda309e800468eb'
SYMS=['native_linux_blk_zone_start_mask_value_v1','native_linux_blk_zone_offset_mask_value_v1','native_linux_blk_zone_aligned_mask_value_v1']
run,sha=ref.run,ref.sha
def compile(b,comp,raw,label):
    q=b/(label+'.o');q.write_bytes(run([comp],input=raw,env={'PATH':''}));return q
def link(b,label,objects):
    so=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objects]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode();lib=C.CDLL(str(so));f=lib.native_linux_blk_zone_mask_direct_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;scalar=[]
    for sym in SYMS:
        s=getattr(lib,sym);s.argtypes=[C.c_uint64,C.c_uint32];s.restype=C.c_uint64;scalar.append(s)
    return f,scalar
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','build'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==ref.PIN;src=SRC.read_bytes();ps=PROV.read_bytes()
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);x,y=[[compile(b,comp,raw,label+str(i)) for i,raw in enumerate([src,ps])] for label in ('a','b')];assert all(o.read_bytes()==p.read_bytes() for o,p in zip(x,y))
        rel=run(['readelf','-Wr',x[0]]).decode();assert rel.count('R_X86_64_PLT32')==3 and all(rel.count(s)==1 for s in SYMS)
        assert {s.split()[-1] for s in run(['nm','-u',x[0]]).decode().splitlines()}==set(SYMS)
        assert not run(['nm','-u',x[1]]).strip() and {s.split()[-1] for s in run(['nm','-g','--defined-only',x[1]]).decode().splitlines()}==set(SYMS)
        f,g=link(b,'forward',x),link(b,'reverse',y[::-1]);old,oo=ref.native(b,comp,ref.SRC.read_bytes(),'old');assert sha(oo.read_bytes())==OLD
        orig=ref.validate(a.original);cs=[ref.oracle(b,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        chunks=sorted({0,1,2,3,U32,*[v for i in range(1,32) for v in ((1<<i)-1,1<<i,(1<<i)+1)]});sectors=(0,1,2,3,511,512,513,U32,1<<32,1<<63,U64-1,U64)
        rows=[(s,c,features,config) for s in sectors for c in chunks for features in (0,1,1023,1024,1025,2048,U32) for config in (0,1)];rng=random.Random(0x20CE)
        rows.extend((rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(2)) for _ in range(12000));d=H.sha256()
        for i,row in enumerate(rows):
            expected=ref.model(*row);assert all(ref.cref(c,row)==expected for c in cs) and all(ref.call(fn,row,skew=i%8)==(0,expected) for fn in (old,f[0],g[0]))
            size=expected[0];sector=row[0]
            for _,sv in (f,g):assert tuple(fn(sector,size) for fn in sv)==expected[1:4]
            d.update(struct.pack('<9Q',*row,*expected))
        assert d.hexdigest()==TRANSCRIPT
        # Separate explicit sizes, no original device/feature/config values involved.
        direct_rows=0
        for size in range(65536):
            for sector in (0,1,size,max(0,size-1),U64):
                mask=(size-1)&U64;offset=sector&mask;result=(sector&(~mask&U64),offset,int(offset==0));assert tuple(fn(sector,size) for fn in f[1])==tuple(fn(sector,size) for fn in g[1])==result;direct_rows+=1
        base=(10,3,1024,1);shapes=0
        for row in (base,(U64,U32,U32,1)):
            for il in (0,1,31,32,33,64):
                for ol in (0,1,39,40,41,64):
                    if (il,ol)!=(32,40):assert ref.call(f[0],row,il,ol,(il+ol)%8)==ref.call(g[0],row,il,ol,(il+ol)%8)==(ref.ERR,None);shapes+=1
        invalid=[]
        for j in (1,2):
            for v in (1<<32,U64):
                row=list(base);row[j]=v;invalid.append(tuple(row))
        invalid.extend((9,3,1024,v) for v in (2,3,1024,U64))
        for i,row in enumerate(invalid):assert ref.call(f[0],row,skew=i%8)==ref.call(g[0],row,skew=i%8)==(ref.ERR,None)
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',x[0]],capture_output=True);assert miss.returncode!=0 and all(s.encode() in miss.stderr for s in SYMS)
        partial='exports('+','.join(SYMS)+')'
        for i,sym in enumerate(SYMS):
            alt='exports('+','.join(s for s in SYMS if s!=sym)+')';obj=compile(b,comp,ps.replace(partial.encode(),alt.encode()),'partial'+str(i));r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'partial.so',x[0],obj],capture_output=True);assert r.returncode!=0 and sym.encode() in r.stderr
        muts=[(b'mask:u64 = int.sub.wrap(wide,one)',b'mask:u64 = int.add.wrap(wide,one)',base),(b'result:u64 = bit.and(sector,inv)',b'result:u64 = bit.and(sector,mask)',base),(b'aligned:bool = compare.eq(off,zero)',b'aligned:bool = compare.ne(off,zero)',base)]
        for i,(needle,repl,w) in enumerate(muts):
            assert ps.count(needle)==1;q=compile(b,comp,ps.replace(needle,repl),'mut'+str(i));bad,sv=link(b,'bad'+str(i),[x[0],q]);assert ref.call(bad,w)!=(0,ref.model(*w))
            for row in invalid:assert ref.call(bad,row)==(ref.ERR,None)
        wrongtype=src.replace(b'(u64,u32) -> (u64)',b'(u64,u32) -> (u32)',1);r=S.run([str(comp)],input=wrongtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'explicit copied sector/size mask geometry typed scalar only','comparison_rows':len(rows),'additional_explicit_size_scalar_vectors_per_link':direct_rows,'additional_scalar_calls_per_link':3*direct_rows,'historical_scalar_calls_per_link':3*len(rows),'compiler_sha256':ref.PIN,'caller_source_sha256':sha(src),'provider_source_sha256':sha(ps),'caller_object_sha256':sha(x[0].read_bytes()),'provider_object_sha256':sha(x[1].read_bytes()),'historical_object_sha256':OLD,'historical_transcript_exact':True,'transcript_sha256':d.hexdigest(),'source_lock_sha256':sha(ref.LOCK.read_bytes()),'original_profiles':['O0','O2','O2-UBSan'],'actual_objects':2,'caller_relocations':3,'direct_relocations':3,'cold_objects_identical':True,'shape_refusals':shapes,'domain_refusals':len(invalid),'missing_provider_link_refused':True,'partial_export_link_refusals':3,'compiled_wrong_provider_mutations_detected':len(muts),'wrong_provider_invalid_bypass':True,'typed_mismatch_refused':True,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
