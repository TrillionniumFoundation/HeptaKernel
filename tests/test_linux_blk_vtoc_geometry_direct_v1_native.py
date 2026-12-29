#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure copied fixed-width geometry through two ordinary typed exports."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_vtoc_geometry_v1_native as ref
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/linux_blk_vtoc_geometry_direct_v1.hepta';PROV=ROOT/'src/linux_blk_vtoc_geometry_scalar_v1.hepta'
OLD='f94fdcaa7480eef31c3e7d9070048e0a860aa6646736b0342c5dd1590b1cc508';TRANSCRIPT='fc002b50ac9beddf28bec629aaaa81727086676aada7079bd66b76ec14b86a88'
SYMS=['native_linux_blk_cchh_scalar_v1','native_linux_blk_cchhb_scalar_v1']
sha,run=ref.sha,ref.run
def compile(b,comp,raw,label):
    q=b/(label+'.o');q.write_bytes(run([comp],input=raw,env={'PATH':''}));return q
def link(b,label,objs):
    so=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    lib=C.CDLL(str(so));f=lib.native_linux_blk_vtoc_geometry_direct_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;g=getattr(lib,SYMS[0]);h=getattr(lib,SYMS[1]);g.argtypes=[C.c_uint16,C.c_uint16,C.c_uint8,C.c_uint8];h.argtypes=[C.c_uint16,C.c_uint16,C.c_uint8,C.c_uint8,C.c_uint8];g.restype=h.restype=C.c_uint64;return f,g,h
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','build','original'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==ref.PIN;source=SRC.read_bytes();provider=PROV.read_bytes()
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);x,y=[[compile(b,comp,raw,label+str(i)) for i,raw in enumerate([source,provider])] for label in ('a','b')];assert all(o.read_bytes()==p.read_bytes() for o,p in zip(x,y))
        rel=run(['readelf','-Wr',x[0]]).decode();assert rel.count('R_X86_64_PLT32')==2 and all(rel.count(s)==1 for s in SYMS)
        assert {s.split()[-1] for s in run(['nm','-u',x[0]]).decode().splitlines()}==set(SYMS)
        assert not run(['nm','-u',x[1]]).strip()
        assert {s.split()[-1] for s in run(['nm','-g','--defined-only',x[1]]).decode().splitlines()}==set(SYMS)
        f,g=link(b,'forward',x),link(b,'reverse',y[::-1]);old,oo=ref.native(b,comp,ref.SRC.read_bytes(),'old');assert sha(oo.read_bytes())==OLD
        orig=ref.validate(a.original);cs=[ref.oracle(b,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        ext=(0,1,2,15,16,255,256,65520,65535);small=(0,1,2,15,16,254,255)
        rows=[(cc,hh,z,h,s) for cc in ext for hh in ext for z in (0,1,255) for h in small for s in small];rows.extend((65535,hh,255,255,255) for hh in range(65536))
        rng=random.Random(0xC11);rows.extend(tuple([rng.randrange(1<<16) for _ in range(2)]+[rng.randrange(256) for _ in range(3)]) for _ in range(12000));d=H.sha256()
        for i,row in enumerate(rows):
            expected=ref.model(*row);assert all(ref.cref(c,row)==expected for c in cs)
            assert all(ref.call(fn,row,skew=i%8)==(0,expected) for fn in (old,f[0],g[0]))
            cc,hh,bb,heads,sectors=row
            for _,a1,a2 in (f,g):assert (a1(cc,hh,heads,sectors),a2(cc,hh,bb,heads,sectors))==expected
            d.update(struct.pack('<7Q',*row,*expected))
        assert d.hexdigest()==TRANSCRIPT
        base=(1,17,3,2,4);shapes=0
        for row in (base,(65535,65535,255,255,255)):
            for il in (0,1,39,40,41,64):
                for ol in (0,1,15,16,17,64):
                    if (il,ol)!=(40,16):
                        assert ref.call(f[0],row,il,ol,(il+ol)%8)==ref.call(g[0],row,il,ol,(il+ol)%8)==(ref.ERR,None);shapes+=1
        invalid=[]
        for j in range(5):
            for v in ((1<<16) if j<2 else 256,(1<<64)-1):
                row=list(base);row[j]=v;invalid.append(tuple(row))
        for i,row in enumerate(invalid):assert ref.call(f[0],row,skew=i%8)==ref.call(g[0],row,skew=i%8)==(ref.ERR,None)
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',x[0]],capture_output=True);assert miss.returncode!=0 and all(k.encode() in miss.stderr for k in SYMS)
        for sym in SYMS:
            ex='exports('+','.join(SYMS)+')';partial=provider.replace(ex.encode(),('exports('+sym+')').encode());q=compile(b,comp,partial,'partial-'+sym)
            miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'partial.so',x[0],q],capture_output=True)
            other=next(s for s in SYMS if s!=sym);assert miss.returncode!=0 and other.encode() in miss.stderr
        muts=[(b'shift:u64 = const() {"value":12}',b'shift:u64 = const() {"value":11}',base,False),(b'result:u64 = int.add.wrap(base,b)',b'result:u64 = int.sub.wrap(base,b)',base,True)]
        for i,(needle,repl,witness,one_only) in enumerate(muts):
            assert provider.count(needle)==1;q=compile(b,comp,provider.replace(needle,repl),'mut'+str(i));bad,_,_=link(b,'bad'+str(i),[x[0],q]);got=ref.call(bad,witness);expected=ref.model(*witness);assert got!=(0,expected)
            if one_only:assert got[1][0]==expected[0] and got[1][1]!=expected[1]
            for row in invalid:assert ref.call(bad,row)==(ref.ERR,None)
        mismatch=source.replace(b'(u16,u16,u8,u8) -> (u64)',b'(u16,u16,u8,u8) -> (u32)',1);r=S.run([str(comp)],input=mismatch,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'copied fixed-width cylinder/head numeric geometry only','comparison_rows':len(rows),'direct_scalar_calls_per_link':2*len(rows),'compiler_sha256':ref.PIN,'caller_source_sha256':sha(source),'provider_source_sha256':sha(provider),'caller_object_sha256':sha(x[0].read_bytes()),'provider_object_sha256':sha(x[1].read_bytes()),'historical_object_sha256':OLD,'historical_transcript_exact':True,'transcript_sha256':d.hexdigest(),'source_lock_sha256':sha(ref.LOCK.read_bytes()),'original_profiles':['O0','O2','O2-UBSan'],'actual_objects':2,'caller_relocations':2,'direct_relocations':2,'cold_objects_identical':True,'shape_refusals':shapes,'domain_refusals':len(invalid),'missing_provider_link_refused':True,'partial_multi_export_link_refusals':2,'compiled_wrong_provider_detected':len(muts),'wrong_provider_domain_bypass':True,'independent_first_scalar_unchanged_when_second_mutated':True,'typed_mismatch_refused':True,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
