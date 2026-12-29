#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Shared typed copied statistical mean and accessor arithmetic; no actual state."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_stat_direct_values_v1_native as prev
import test_linux_blk_iolatency_stat_v1_native as lat
ref=prev.req;ROOT=Path(__file__).resolve().parents[1]
A=ROOT/'src/linux_blk_stat_access_shared_values_v1.hepta';B=ROOT/'src/linux_blk_iolatency_access_shared_values_v1.hepta';P=ROOT/'src/linux_blk_stat_mean_scalar_v1.hepta'
MEAN='native_linux_blk_stat_mean_scalar_v1';DIV=prev.PROVSYM;U32,U64,ERR=prev.U32,prev.U64,prev.ERR
OLDSTAT='75b000d208af487293f0109183ca7bc61047e2b8bbb021cb1954a71510d2dcc1';OLDLAT='1e379be09fd6e8b267b5e252b853d329c97d6a796e3f68854ba91431c825d160';SDIG='c2ebbd93f85f42054efca914188baf528fc58fa76a7e2e355d1da44b8f6240b9';LDIG='3f8f876ee8e6f78d4536362d251cfa998447df659ac5385d4446fa8a8a7317de'
DHEAD='ef8a05240f1408792324d1036584e69fb1ed2fb1';DBLOB='b7726b81864d67696159e8697beb1f95e26a1c63'
COMMON_HEAD='e976a6a5936489d3d9ad430a91dd329d7aa73919'
MSHA='a581df0e3c39bb5056244b10e3a7097e0ff8d8210a455e10ea24b6839fda01a4';MOBJ='24b39cef6ded12b0def793558d40e017dd5915862378fa8a53b081881ffdad0f'
UHEAD='0825c43ff5a7b589aefee87d17642a377e22d609';UBLOB='995d45693b43b8eebd0e59bb6ad3e1ea093a9e7e';USHA='9e1cf7a64d2be4bbd1111db986f64d418ef4693f01b27ff3cf24d305199e1529';UOBJ='6297fda1e2dad940cc54cc64f9d2135ef32ca8255c375d17d83cb24f07d9865a'
GET='native_linux_get_unaligned_le64_v1';PUT='native_linux_put_unaligned_le64_v1'

run,sha=prev.geo.run,prev.sha
def link(b,label,objects,old=False):
    so=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objects]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode();lib=C.CDLL(str(so));funcs=[]
    for sym in (('native_linux_blk_stat_mean_shared_values_v1','native_linux_blk_iolatency_mean_shared_values_v1') if old else ('native_linux_blk_stat_access_shared_values_v1','native_linux_blk_iolatency_access_shared_values_v1')):
        f=getattr(lib,sym);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;funcs.append(f)
    if not old:
        f=getattr(lib,MEAN);f.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint32];f.restype=C.c_uint64;funcs.append(f)
    return funcs
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','build','div-provider','unaligned-provider'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==prev.geo.PIN;srcs=[A.read_bytes(),B.read_bytes(),P.read_bytes(),a.div_provider.read_bytes(),a.unaligned_provider.read_bytes()]
    assert sha(srcs[0])=='691cf1a1c70f82e55b176f1fc37e6c75ec3d9ee5f4b2da040e5241d7a6b0123f' and sha(srcs[1])=='178d9568ed1db5a581fe0f3077f3f8250facfea50249e1e4e1f92b2248a70585'
    assert sha(srcs[2])==MSHA and sha(srcs[4])==USHA and H.sha1(b'blob '+str(len(srcs[4])).encode()+b'\0'+srcs[4]).hexdigest()==UBLOB
    assert sha(srcs[3])==prev.PROVIDER_SHA and H.sha1(b'blob '+str(len(srcs[3])).encode()+b'\0'+srcs[3]).hexdigest()==DBLOB
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);sets=[]
        for label in ('a','b'):
            paths=[b/(label+str(i)+'.o') for i in range(5)]
            for q,s in zip(paths,srcs):prev.compile(comp,s,q)
            sets.append(paths)
        x,y=sets;assert all(o.read_bytes()==q.read_bytes() for o,q in zip(x,y)) and sha(x[3].read_bytes())==prev.OBJECT_SHA and sha(x[2].read_bytes())==MOBJ and sha(x[4].read_bytes())==UOBJ
        for obj,expect in zip(x,({MEAN:1,GET:12,PUT:5},{MEAN:1,GET:11,PUT:5},{DIV:1},{},{})):
            rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==sum(expect.values()) and all(rel.count(k)==v for k,v in expect.items());assert {z.split()[-1] for z in run(['nm','-u',obj]).decode().splitlines()}==set(expect)
        ni=link(b,'forward',x);nr=link(b,'reverse',y[::-1])
        oldobj=[b/'oldstat.o',b/'oldlat.o']
        for obj,src,pin in zip(oldobj,((ROOT/'src/linux_blk_stat_mean_shared_values_v1.hepta').read_bytes(),(ROOT/'src/linux_blk_iolatency_mean_shared_values_v1.hepta').read_bytes()),(OLDSTAT,OLDLAT)):prev.compile(comp,src,obj);assert sha(obj.read_bytes())==pin
        old=link(b,'old',[*oldobj,x[2],x[3]],True)
        sf=ref.validate(a.original);sc=[ref.oracle(b,sf,opt) for opt in ('O0','O2')]
        edge=[0,1,2,7,8,511,512,U32-1,U32,1<<32,1<<63,U64-1,U64];counts=[0,1,2,7,8,(1<<31)-1,1<<31,U32-1,U32];rows=[]
        for count in counts:
            for scount in counts:
                for mean in edge:
                    for sb in edge:rows.append((2,mean,10,100,count,U64,123,5,101,scount,sb,0))
        for mode in (0,1):
            for count in counts:
                for batch in edge:
                    for val in edge:rows.append((mode,123,50,100,count,batch,321,5,101,10,0,val))
        rng=random.Random(0x57A7)
        for _ in range(15000):rows.append((rng.randrange(3),*[rng.randrange(1<<64) for _ in range(3)],rng.randrange(1<<32),*[rng.randrange(1<<64) for _ in range(4)],rng.randrange(1<<32),*[rng.randrange(1<<64) for _ in range(2)]))
        ds=H.sha256();direct=0;bypassed=0;highbit_rows=0
        for k,row in enumerate(rows):
            expected=ref.model(*row);highbit_rows+=int((1<<63) in row or (1<<63) in expected);assert all(ref.cref(c,row)==expected for c in sc) and all(ref.call(fn,row,skew=k%8)==(0,expected) for fn in (old[0],ni[0],nr[0]))
            if row[0]==2:
                total=(row[4]+row[9])&U32;args=(row[1],row[10],row[4],total)
                assert ni[2](*args)==nr[2](*args)==expected[0];direct+=1;bypassed+=total<=row[4]
            ds.update(struct.pack('<17Q',*row,*expected))
        assert ds.hexdigest()==SDIG
        lf=lat.validate(a.original);lc=[lat.oracle(b,lf,flags,'lat-'+label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        ext=(0,1,2,3,U32-1,U32)
        lrows=[(mode,mean,mn,mx,count,batch,sm,sn,sx,sc,sb) for mode in range(4) for count in ext for sc in ext for mean,mn,mx,batch,sm,sn,sx,sb in ((0,1,2,3,4,5,6,7),(U64,U64,U64,U64,U64,U64,U64,U64),(1,2,U64,2,U64,0,3,U64),(U64-1,0,7,8,3,U64,9,10))]
        rng=random.Random(0x10A7)
        for _ in range(16000):lrows.append((rng.randrange(4),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64)))
        dl=H.sha256()
        for k,row in enumerate(lrows):
            expected=lat.model(*row);highbit_rows+=int((1<<63) in row or (1<<63) in expected);assert all(lat.cref(c,row)==expected for c in lc) and all(lat.call(fn,row,skew=k%8)==(0,expected) for fn in (old[1],ni[1],nr[1]))
            if row[0]==1:
                total=(row[4]+row[9])&U32;args=(row[1],row[10],row[4],total)
                assert ni[2](*args)==nr[2](*args)==expected[0];direct+=1;bypassed+=total<=row[4]
            dl.update(struct.pack('<16Q',*row,*expected))
        assert dl.hexdigest()==LDIG
        for i,sym in ((2,MEAN),(3,DIV),(4,GET)):
            r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',*[obj for j,obj in enumerate(x) if j!=i]],capture_output=True);assert r.returncode!=0 and sym.encode() in r.stderr
        sw=(2,7,1,8,5,9,99,0,10,2,12,0);lw=(1,4,1,8,2,9,0,0,12,2,5)
        muts=[(2,b'product:u64 = int.mul.wrap(cm,wide)',b'product:u64 = int.add.wrap(cm,wide)'),(3,b'q:u64 = int.div.checked(dividend,d)',b'q:u64 = int.add.wrap(dividend,d)')]
        for num,needle,repl in muts:
            raw=srcs[num];assert needle in raw;bad=b/('bad'+str(num)+'.o');prev.compile(comp,raw.replace(needle,repl,1),bad);objs=x[:];objs[num]=bad;mut=link(b,'mut'+str(num),objs)
            assert ref.call(mut[0],sw)!=(0,ref.model(*sw)) and lat.call(mut[1],lw)!=(0,lat.model(*lw))
            for row in ((0,*sw[1:]),(1,*sw[1:]),(2,7,1,8,U32,9,99,0,10,1,12,0)):
                assert ref.call(mut[0],row)==(0,ref.model(*row))
            for row in ((0,*lw[1:]),(2,*lw[1:]),(3,*lw[1:]),(1,4,1,8,U32,9,0,0,12,2,5)):
                assert lat.call(mut[1],row)==(0,lat.model(*row))
            assert mut[2](7,12,U32,0)==7 and mut[2](7,12,0,0)==7
        # Valid copied exact-size views make scalar LE64 high-bit data unambiguous.
        assert highbit_rows>0
        for i,sym in enumerate(('get_le64_unrolled','put_le64_unrolled')):
            raw=srcs[4];begin=raw.index(b'fn '+sym.encode()+b'(');end=raw.index(b'\nend\n',begin);segment=raw[begin:end];pattern=b'shift0:u64 = const() {"value":0}';assert segment.count(pattern)==1
            wrong=raw[:begin]+segment.replace(pattern,b'shift0:u64 = const() {"value":8}')+raw[end:];obj=b/('wrong-access'+str(i)+'.o');prev.compile(comp,wrong,obj);objects=x[:];objects[4]=obj;bad=link(b,'bad-access'+str(i),objects)
            assert ref.call(bad[0],sw)!=(0,ref.model(*sw)) and lat.call(bad[1],lw)!=(0,lat.model(*lw))
            assert ref.call(bad[0],sw,il=95)==(ERR,None) and lat.call(bad[1],lw,il=87)==(ERR,None)
        refusals=0
        sinvalid=[(3,*sw[1:]),(2,7,1,8,1<<32,9,99,0,10,2,12,0)]
        for row in sinvalid:
            for funcs in (ni,nr):assert ref.call(funcs[0],row)==(ERR,None) and ref.call(funcs[0],row,il=95)==(ERR,None);refusals+=2
        linvalid=[]
        for j,values in ((0,(4,U64)),(4,(1<<32,U64)),(9,(1<<32,U64))):
            for val in values:
                row=list(lw);row[j]=val;linvalid.append(tuple(row))
        for row in linvalid:
            for funcs in (ni,nr):assert lat.call(funcs[1],row)==(ERR,None);refusals+=1
        for i,needle,repl in ((0,b'(u64,u64,u32,u32) -> (u64)',b'(u64,u64,u32,u32) -> (u32)'),(1,b'(u64,u64,u32,u32) -> (u64)',b'(u64,u64,u32,u32) -> (u32)')):
            raw=srcs[i].replace(needle,repl,1);r=S.run([str(comp)],input=raw,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'same copied statistic callers with optional unrolled LE64 provider, full historical corpus; old verifier unchanged','historical_verifier_sha256':'862a1889c307c92fd9b8b6e478e3bc18f8ba67d6baccb8bf943eea8084d56fcf','stat_historical_rows':len(rows),'iolatency_historical_rows':len(lrows),'direct_mean_value_rows_per_link':direct,'direct_mean_guard_bypass_rows_per_link':bypassed,'compiler_sha256':prev.geo.PIN,'stat_caller_source_sha256':sha(srcs[0]),'stat_caller_object_sha256':sha(x[0].read_bytes()),'iolatency_caller_source_sha256':sha(srcs[1]),'iolatency_caller_object_sha256':sha(x[1].read_bytes()),'shared_mean_provider_source_sha256':sha(srcs[2]),'shared_mean_provider_object_sha256':sha(x[2].read_bytes()),'div_provider_repository_commit':DHEAD,'div_provider_git_blob':DBLOB,'div_provider_source_sha256':prev.PROVIDER_SHA,'div_provider_object_sha256':prev.OBJECT_SHA,'historical_stat_object_sha256':OLDSTAT,'historical_iolatency_object_sha256':OLDLAT,'stat_historical_transcript_sha256':ds.hexdigest(),'iolatency_historical_transcript_sha256':dl.hexdigest(),'stat_source_lock_sha256':sha(ref.LOCK.read_bytes()),'iolatency_source_lock_sha256':sha(lat.LOCK.read_bytes()),'stat_original_profiles':['O0','O2'],'iolatency_original_profiles':['O0','O2','O2-UBSan'],'histories_exact':True,'actual_objects':len(x),'actual_internal_objects':3,'direct_relocations':sum(run(['readelf','-Wr',obj]).decode().count('R_X86_64_PLT32') for obj in x),'actual_caller_relocations':sum(run(['readelf','-Wr',obj]).decode().count('R_X86_64_PLT32') for obj in x[:2]),'shared_provider_relocations':run(['readelf','-Wr',x[2]]).decode().count('R_X86_64_PLT32'),'cold_object_sets_identical':True,'missing_provider_link_refusals':3,'shared_mean_repository_commit':COMMON_HEAD,'unaligned_provider_repository_commit':UHEAD,'unaligned_provider_git_blob':UBLOB,'unaligned_provider_source_sha256':USHA,'unaligned_provider_object_sha256':UOBJ,'compiled_wrong_accessor_mutations_detected':2,'wrong_accessor_shape_bypass':True,'valid_high_bit_rows':highbit_rows,'compiled_wrong_provider_mutations_detected':2,'both_consumers_wrong_when_mean_provider_mutated':True,'both_consumers_nonmean_and_wrapped_guard_bypass':True,'adapter_no_write_refusals':refusals,'typed_mismatch_refusals':2,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
