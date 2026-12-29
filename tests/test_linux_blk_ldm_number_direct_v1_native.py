#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic copied BE number, exact getter provider for valid extents."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_ldm_number_v1_native as ref
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_blk_ldm_number_direct_v1.hepta'
HEAD='e92c01b757c0419a53a4604a61487a661a639cce';BLOB='85a3b3626d227464a255cff9bcd17dd820f42f06';PSHA='5764339a79dfa18249fb4f5e21b0a5f15cefe3851f5a7b239df7baa42dd9710d';POBJ='541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b'
OLD='2192274ab7d84d9ae8be3da01d74e8dd4bf87f880eb01aea17a35e79fb48393a';TRANSCRIPT='a76a04129719e92bb42818620b461fcb48222827583e689a67e873f27e7099ca'
SYMS={f'native_linux_get_unaligned_be{w}_v1':c for w,c in ((16,1),(24,2),(32,3),(48,1),(64,1))}
run,sha=ref.run,ref.sha
def native(b,comp,source,provider,label,reverse=False):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=source,env={'PATH':''}))
    assert {l.split()[-1] for l in run(['nm','-u',obj]).decode().splitlines()}==set(SYMS)
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==sum(SYMS.values())
    for sym,count in SYMS.items():assert rel.count(sym)==count
    so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([provider,obj] if reverse else [obj,provider])]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_ldm_number_direct_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,obj
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original','provider'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==ref.PIN
    source=SRC.read_bytes();pr=a.provider.read_bytes();assert sha(pr)==PSHA and ref.ident(pr)['git_blob_sha1']==BLOB
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as tmp:
        b=Path(tmp);ps=[b/'provider-a.o',b/'provider-b.o']
        for obj in ps:obj.write_bytes(run([comp],input=pr,env={'PATH':''}));assert sha(obj.read_bytes())==POBJ and not run(['nm','-u',obj]).strip()
        f,x=native(b,comp,source,ps[0],'a');g,y=native(b,comp,source,ps[1],'b',True);assert x.read_bytes()==y.read_bytes()
        old,oldobj=ref.native(b,comp,ref.SRC.read_bytes(),'old');assert sha(oldobj.read_bytes())==OLD
        orig=ref.validate(a.original);cs=[ref.oracle(b,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        rng=random.Random(0x1D4);rows=[]
        for width in range(256):
            low=1+width if 1<=width<=8 else 1
            for length in range(low,10):
                for fill in (0,1,127,128,255):rows.append(bytes([width])+bytes([fill])*(length-1))
                rows.append(bytes([width])+rng.randbytes(length-1))
        for width in range(1,9):
            for bit in range(width*8):rows.append(bytes([width])+(1<<bit).to_bytes(width,'big'))
        for _ in range(16000):
            width=rng.randrange(1,9);rows.append(bytes([width])+rng.randbytes(rng.randrange(width,9)))
        d=H.sha256();widths=[0]*9;provider_calls=0;high_bit=0
        for idx,row in enumerate(rows):
            expected=ref.model(row);assert all(ref.cref(c,row)==expected for c in cs)
            assert all(ref.call(fn,row,skew=idx%8)==(0,expected) for fn in (f,g,old))
            d.update(struct.pack('<Q',len(row))+row+struct.pack('<2Q',*expected));w=row[0]
            if 1<=w<=8:widths[w]+=1;provider_calls+=2 if w==7 else int(w>1);high_bit+=w==8 and expected[0]>=1<<63
            else:widths[0]+=1
        assert d.hexdigest()==TRANSCRIPT
        shapes=0
        for row in (bytes([8])+bytes(8),bytes([0])+bytes(8)):
            for il in (0,9,10,64):
                for ol in (0,1,15,16,17,32):
                    if (il,ol)!=(9,16):
                        assert ref.call(f,row,il,ol,(il+ol)%8)==ref.call(g,row,il,ol,(il+ol)%8)==(ref.ERR,None);shapes+=1
        shortages=[]
        for width in range(1,9):
            for length in range(1,width+1):shortages.append(bytes([width])+rng.randbytes(length-1))
        for idx,row in enumerate(shortages):assert ref.call(f,row,skew=idx%8)==ref.call(g,row,skew=idx%8)==(ref.ERR,None)
        r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',x],capture_output=True);assert r.returncode!=0 and all(k.encode() in r.stderr for k in SYMS)
        for bits in (16,24,32,48,64):
            name='native_linux_get_unaligned_be'+str(bits)+'_v1';start=pr.index(b'fn '+name.encode()+b'(');end=pr.index(b'\nend\n',start);s=pr[start:end];assert s.count(b'{"value":true}')==1
            mutated=pr[:start]+s.replace(b'{"value":true}',b'{"value":false}')+pr[end:];bad=b/('provider-mut'+str(bits)+'.o');bad.write_bytes(run([comp],input=mutated,env={'PATH':''}));mut,_=native(b,comp,source,bad,'mut'+str(bits))
            width=bits//8;witness=bytes([width,*range(1,width+1)])
            assert ref.call(mut,witness)!=(0,ref.model(witness))
            for bypass in (b'\0',b'\xff',b'\x01\x7f'):
                assert ref.call(mut,bypass)==(0,ref.model(bypass))
            assert ref.call(mut,bytes([width]))==(ref.ERR,None)
        wrongtype=source.replace(b'(readbuf,u64) -> (u64)',b'(readbuf,u64) -> (u32)',1);r=S.run([str(comp)],input=wrongtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'synthetic copied BE number only; no metadata parser','comparison_rows':len(rows),'width_counts_zero_invalid_then_1_to_8':widths,'actual_provider_calls_per_linked_corpus':provider_calls,'valid_width_8_high_bit':high_bit,'compiler_sha256':ref.PIN,'source_sha256':sha(source),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(ref.LOCK.read_bytes()),'provider_repository_commit':HEAD,'provider_git_blob':BLOB,'provider_source_sha256':PSHA,'provider_object_sha256':POBJ,'historical_object_sha256':OLD,'historical_transcript_exact':True,'transcript_sha256':d.hexdigest(),'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'actual_objects':2,'caller_relocations':sum(SYMS.values()),'direct_relocations':sum(SYMS.values()),'shape_no_write_refusals':shapes,'truncated_valid_width_no_write_refusals':len(shortages),'missing_provider_link_refused':True,'wrong_endian_same_symbol_providers_detected':5,'marker_and_single_byte_bypass':True,'short_extent_bypass':True,'typed_mismatch_refused':True,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
