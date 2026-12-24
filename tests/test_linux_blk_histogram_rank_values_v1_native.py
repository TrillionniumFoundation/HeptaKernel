#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic eight-bin rank mathematics only. No scheduler/timer/reset."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-histogram-rank-values-v1-source-lock.json';SRC=ROOT/'src/linux_blk_histogram_rank_values_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U32=(1<<32)-1;ERR=(1<<64)-22
HEAD='e92c01b757c0419a53a4604a61487a661a639cce';BLOB='85a3b3626d227464a255cff9bcd17dd820f42f06';PSHA='5764339a79dfa18249fb4f5e21b0a5f15cefe3851f5a7b239df7baa42dd9710d';POBJ='541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b'
GET='native_linux_get_unaligned_le32_v1';PUT='native_linux_put_unaligned_le32_v1'
def sha(raw):return H.sha256(raw).hexdigest()
def ident(raw):return {'bytes':len(raw),'sha256':sha(raw),'git_blob_sha1':H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original,git):
    lock=json.loads(LOCK.read_text());commit=lock['linux_commit'];assert commit=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    data={p:(original/lock.get('source_basenames',{}).get(p,Path(p).name)).read_bytes() for p in lock['upstream']};assert all(ident(v)==lock['upstream'][p] for p,v in data.items())
    lines=run(['git','-C',git,'ls-tree',commit,'--',*data]).decode().splitlines();assert {l.split('\t')[1]:l.split('\t')[0].split()[2] for l in lines}=={p:ident(raw)['git_blob_sha1'] for p,raw in data.items()}
    parts=[]
    for p,start,end,inc in lock['extraction_rules']:
        raw=data[p];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if inc else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'};return parts
def oracle(b,parts,flags,label):
    enum,macro,alias,sample,empty,rank,scan=parts
    raw=b'#include <stdint.h>\nenum {\n'+enum+b'\n};\n'+macro+b'\n'+alias+b'\n_Static_assert(KYBER_LATENCY_BUCKETS==8,"original bucket count");\n'
    raw+=b'int original(const uint32_t *buckets,unsigned int percentile,uint32_t *out){unsigned int bucket,samples=0,percentile_samples;out[0]=out[1]=0;\n'+sample+b'\nout[0]=samples;\n'+empty+b'\n'+rank+b'\nout[1]=percentile_samples;\n'+scan+b'\nreturn bucket;}\n'
    c=b/(label+'.c');c.write_bytes(raw);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',c,'-o',so]);f=C.CDLL(str(so)).original;f.argtypes=[C.POINTER(C.c_uint32),C.c_uint32,C.POINTER(C.c_uint32)];f.restype=C.c_int;return f
def cref(f,row):
    inp=(C.c_uint32*8)(*row[:8]);out=(C.c_uint32*2)();res=f(inp,row[8],out);return out[0],out[1],res&U32
def model(row):
    bins=row[:8];samples=sum(bins)&U32
    if not samples:return 0,0,U32
    rank=((samples*row[8]+99)&U32)//100
    # Independent prefix arithmetic (wide sum), equivalent to reducing rank.
    chosen=7
    for i in range(7):
        if sum(bins[:i+1])>=rank:chosen=i;break
    return samples,rank,chosen
def call(f,row,il=36,ol=12,skew=0):
    off=24+skew;buf=C.create_string_buffer(b'\x81'*off+struct.pack('<9I',*row)+b'\x61'*128);out=C.create_string_buffer(b'\xaa'*(off+128));bi,bo=bytes(buf),bytes(out)
    r=f(C.addressof(buf)+off,il,C.addressof(out)+off,ol);now=bytes(out);assert bytes(buf)==bi and now[:off]==bo[:off] and now[off+12:]==bo[off+12:]
    if r:assert now==bo;return r,None
    return r,struct.unpack('<3I',now[off:off+12])
def native(b,comp,src,provider,label,reverse=False):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=src,env={'PATH':''}));assert {v.split()[-1] for v in run(['nm','-u',obj]).decode().splitlines()}=={GET,PUT}
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==6 and rel.count(GET)==rel.count(PUT)==3
    so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([provider,obj] if reverse else [obj,provider])]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode();f=C.CDLL(str(so)).native_linux_blk_histogram_rank_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,obj
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','linux-git','build','provider'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;source=SRC.read_bytes();pr=a.provider.read_bytes();assert sha(pr)==PSHA and ident(pr)['git_blob_sha1']==BLOB
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);parts=validate(a.original,a.linux_git);cs=[oracle(b,parts,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        ps=[b/'provider-a.o',b/'provider-b.o']
        for obj in ps:obj.write_bytes(run([comp],input=pr,env={'PATH':''}));assert sha(obj.read_bytes())==POBJ and not run(['nm','-u',obj]).strip()
        f,x=native(b,comp,source,ps[0],'a');g,y=native(b,comp,source,ps[1],'b',True);assert x.read_bytes()==y.read_bytes()
        rows=[]
        for count in (0,1,2,99,100,101,499,500,U32-1,U32):
            for pos in range(8):
                for pct in range(101):
                    bins=[0]*8;bins[pos]=count;rows.append(tuple(bins)+(pct,))
        for pair in ((U32,1),(U32,2),(1<<31,1<<31),(1<<31,1<<31|1),(U32,0)):
            for pct in range(101):rows.append((*pair,0,0,0,0,0,0,pct))
        rng=random.Random(0xB008)
        for i in range(22000):
            bins=tuple(rng.randrange(1<<32) if i%2 else rng.randrange(1000) for _ in range(8));rows.append(bins+(rng.randrange(101),))
        # explicit numerator product and +99 wrap boundaries.
        for pct in (1,2,17,90,99,100):
            for q in (U32//pct,(U32-99)//pct):
                for j in range(-2,3):
                    n=max(0,min(U32,q+j));rows.append((n,0,0,0,0,0,0,0,pct))
        d=H.sha256();selected=[0]*8;stats={'sample_sum_wrap':0,'wrapped_empty':0,'product_wrap':0,'round_add_wrap':0,'nonempty_rank_zero':0,'empty_rows':0}
        for i,row in enumerate(rows):
            expected=model(row);assert all(cref(c,row)==expected for c in cs) and call(f,row,skew=i%8)==call(g,row,skew=i%8)==(0,expected),row
            n,r,bucket=expected;stats['sample_sum_wrap']+=sum(row[:8])>U32;stats['wrapped_empty']+=sum(row[:8])>U32 and n==0;stats['empty_rows']+=n==0
            if n:
                product=n*row[8];stats['product_wrap']+=product>U32;stats['round_add_wrap']+=(product&U32)+99>U32;stats['nonempty_rank_zero']+=r==0;selected[bucket]+=1
            d.update(struct.pack('<12I',*row,*expected))
        assert all(stats.values()) and all(selected), (stats,selected)
        base=(1,2,3,4,5,6,7,8,90);shapes=0
        for il in (0,1,35,36,37,64):
            for ol in (0,1,11,12,13,32):
                if (il,ol)!=(36,12):assert call(f,base,il,ol)==call(g,base,il,ol)==(ERR,None);shapes+=1
        invalid=[base[:-1]+(v,) for v in (101,102,999,U32)]
        for row in invalid:assert call(f,row)==call(g,row)==(ERR,None)
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',x],capture_output=True);assert miss.returncode!=0 and GET.encode() in miss.stderr and PUT.encode() in miss.stderr
        for i,sym in enumerate((GET,PUT)):
            begin=pr.index(b'fn '+sym.encode()+b'(');end=pr.index(b'\nend\n',begin);seg=pr[begin:end];old=b'{"value":false}';assert seg.count(old)==1
            wrong=pr[:begin]+seg.replace(old,b'{"value":true}')+pr[end:];q=b/('bad-provider'+str(i)+'.o');q.write_bytes(run([comp],input=wrong,env={'PATH':''}));bad,_=native(b,comp,source,q,'wrong'+str(i))
            assert call(bad,base)!=(0,model(base))
            # Output is refused on a wrong shape before either provider.
            assert call(bad,base,il=35)==(ERR,None)
        mutants=[
          (b'added:u32 = int.add.wrap(bs,v)',b'added:u32 = bit.xor(bs,v)',base),
          (b'product:u32 = int.mul.wrap(rs,rp)',b'product:u32 = int.add.wrap(rs,rp)',base),
          (b'add:u32 = const() {"value":99}',b'add:u32 = const() {"value":98}',(1,0,0,0,0,0,0,0,1)),
          (b'hit:bool = compare.le(tl,count)',b'hit:bool = compare.lt(tl,count)',(1,0,0,0,0,0,0,0,100))]
        for i,(needle,replacement,witness) in enumerate(mutants):
            assert source.count(needle)==1;mut,_=native(b,comp,source.replace(needle,replacement),ps[0],'caller-mut'+str(i))
            assert call(mut,witness)!=(0,model(witness))
        wrongtype=source.replace(b'(readbuf,u64) -> (u64)',b'(readbuf,u64) -> (u32)',1);r=S.run([str(comp)],input=wrongtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'synthetic eight-bin numeric sum/rank only, no scheduler control/reset/timer','comparison_rows':len(rows),**stats,'selected_bucket_counts':selected,'compiler_sha256':PIN,'source_sha256':sha(source),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'exact_original_git_paths_verified':len(json.loads(LOCK.read_text())['upstream']),'provider_repository_commit':HEAD,'provider_git_blob':BLOB,'provider_source_sha256':PSHA,'provider_object_sha256':POBJ,'actual_objects':2,'caller_relocations':6,'direct_relocations':6,'cold_objects_identical':True,'original_profiles':['O0','O2','O2-UBSan'],'transcript_sha256':d.hexdigest(),'shape_no_write_refusals_per_native':shapes,'percentile_domain_no_write_refusals_per_native':len(invalid),'missing_provider_link_refused':True,'compiled_wrong_same_symbol_providers_detected':2,'wrong_provider_shape_bypass':True,'compiled_caller_mutants_detected':len(mutants),'typed_mismatch_refused':True,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
