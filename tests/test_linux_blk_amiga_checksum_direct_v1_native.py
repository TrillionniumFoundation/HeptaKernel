#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic copied BE word checksum reuses canonical unaligned scalar."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_amiga_checksum_v1_native as ref
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_blk_amiga_checksum_direct_v1.hepta'
SYM='native_linux_get_unaligned_be32_v1'
OBJ='541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b'
SHA='5764339a79dfa18249fb4f5e21b0a5f15cefe3851f5a7b239df7baa42dd9710d'
BLOB='85a3b3626d227464a255cff9bcd17dd820f42f06'
HEAD='e92c01b757c0419a53a4604a61487a661a639cce'
OLD='0e308b761dc8f2ae4b09ea14ff476eb154b296c286dd3c8b9021c5d33b935106'
TRANSCRIPT='ea40d56e2e41aa96e79fc40db4d645296b78084be5d17ef3c2cc157d14defdc4'
sha,run=ref.sha,ref.run
def native(b,c,src,label,provider,reverse=False):
    obj=b/(label+'.o');obj.write_bytes(run([c],input=src,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',SYM]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(SYM)==1
    so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([provider,obj] if reverse else [obj,provider])])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_amiga_checksum_direct_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original','unaligned-provider'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==ref.PIN
    source=SRC.read_bytes();pr=a.unaligned_provider.read_bytes()
    assert sha(pr)==SHA and ref.ident(pr)['git_blob_sha1']==BLOB
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as temp:
        b=Path(temp);ps=[b/'providerA.o',b/'providerB.o']
        for provider in ps:
            provider.write_bytes(run([comp],input=pr,env={'PATH':''}));assert sha(provider.read_bytes())==OBJ and not run(['nm','-u',provider]).strip()
        f,x=native(b,comp,source,'a',ps[0]);g,y=native(b,comp,source,'b',ps[1],True);assert x.read_bytes()==y.read_bytes()
        old,oldobj=ref.native(b,comp,ref.SRC.read_bytes(),'old');assert sha(oldobj.read_bytes())==OLD
        orig=ref.validate(a.original);cs=[ref.oracle(b,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        rng=random.Random(0xA61A);rows=[]
        for count in range(128):
            for w in (0,1,0x01020304,0x80000000,ref.U32-1,ref.U32):rows.append(w.to_bytes(4,'big')*count)
            rows.append(rng.randbytes(count*4))
        for bit in range(32):rows.append((1<<bit).to_bytes(4,'big'))
        rows.extend(rng.randbytes(rng.randrange(128)*4) for _ in range(12000))
        d=H.sha256();calls=0
        for idx,row in enumerate(rows):
            expected=ref.model(row);assert all(ref.cref(c,row)==expected for c in cs)
            assert all(ref.call(fn,row,skew=idx%8)==(0,expected) for fn in (f,g,old))
            d.update(struct.pack('<Q',len(row))+row+struct.pack('<Q',expected));calls+=len(row)//4
        assert d.hexdigest()==TRANSCRIPT
        shapes=0
        for row in (b'',bytes(508)):
            exact=8+len(row)
            for il in (0,1,7,exact,max(0,exact-1),exact+1,exact+4):
                for ol in (0,1,7,8,9,32):
                    if (il,ol)!=(exact,8):
                        assert ref.call(f,row,il,ol,(il+ol)%8)==ref.call(g,row,il,ol,(il+ol)%8)==(ref.ERR,None);shapes+=1
        badcounts=(128,129,1<<31,ref.U32,1<<32,ref.MAX)
        for count in badcounts:
            assert ref.call(f,b'',count=count)==ref.call(g,b'',count=count)==(ref.ERR,None)
        for count in range(1,128):
            for length in (count-1,count+1):
                assert ref.call(f,bytes(length*4),count=count)==ref.call(g,bytes(length*4),count=count)==(ref.ERR,None)
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',x],capture_output=True);assert miss.returncode!=0 and SYM.encode() in miss.stderr
        # Wrong same typed external provider: only change BE32 endianness.
        begin=pr.index(b'fn '+SYM.encode()+b'(');end=pr.index(b'\nend\n',begin);target=pr[begin:end]
        assert target.count(b'{"value":true}')==1
        mutant=pr[:begin]+target.replace(b'{"value":true}',b'{"value":false}')+pr[end:]
        badprovider=b/'bad-provider.o';badprovider.write_bytes(run([comp],input=mutant,env={'PATH':''}));bad,_=native(b,comp,source,'bad',badprovider)
        witness=bytes.fromhex('01020304ffffffff00000001')
        assert ref.call(bad,witness)!=(0,ref.model(witness)) and ref.call(bad,b'')==(0,0)
        # Invalid extent must not reach external reading, even under wrong provider.
        assert ref.call(bad,witness,count=2)==(ref.ERR,None)
        badtype=source.replace(b'(readbuf,u64) -> (u64)',b'(readbuf,u64) -> (u32)',1);refusal=S.run([str(comp)],input=badtype,env={'PATH':''},capture_output=True);assert refusal.returncode!=0 and not refusal.stdout
        receipt={'status':'PASS','scope':'synthetic copied BE u32 word arithmetic through exact unaligned accessor; no metadata or repair','source_sha256':sha(source),'native_object_sha256':sha(x.read_bytes()),'compiler_sha256':ref.PIN,'unaligned_provider_repository_commit':HEAD,'unaligned_provider_git_blob':BLOB,'unaligned_provider_source_sha256':SHA,'unaligned_provider_object_sha256':OBJ,'comparison_rows':len(rows),'word_reads_per_linked_corpus':calls,'historical_object_sha256':OLD,'historical_transcript_exact':True,'transcript_sha256':d.hexdigest(),'original_profiles':['O0','O2','O2-UBSan'],'source_lock_sha256':sha(ref.LOCK.read_bytes()),'native_cold_objects_identical':True,'actual_objects':2,'caller_relocations':1,'direct_relocations':1,'missing_provider_link_refused':True,'same_symbol_wrong_endian_provider_detected':True,'zero_count_bypass_exact':True,'invalid_extent_bypass_exact':True,'typed_mismatch_refused':True,'shape_refusals':shapes,'count_domain_refusals':len(badcounts),'extent_refusals':254,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
