#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse pure typed sector-number primitive in prior copied zone chain."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_zone_math_direct_values_v1_native as prev
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/linux_blk_zone_unit_direct_values_v1.hepta';UNIT=ROOT/'src/linux_blk_sector_scalar_v1.hepta'
OLD='8331bb3dfbbf8d1dadc7e364a3d9e80232dd1f349fefc2a2e7bfdd424446167c';ZSHA='b7bb900e30a96ef31ccd7b5617dd47e3902165c511affce6e759e402c9f2ed30';ZOBJ='4bdb23d3a72ff6d48070d9866acf37f1f2e0daa6bed886b87a9e9368911a4042'
ZHEAD='585b1d252e1238695e6ed66ef14e220f138850cc'
UHEAD='9563e861331c5e3c9f0f1aa7df97fd3a58a68932';UBLOB='1acc2bee2742e9127948fd03d1a53cc330c71e84';USHA='b53876058287286b7217f968e61ec23779ae562c53443af8c941c55fb6b677b4';UOBJ='3db723d2377cb50fbd7267f2c4f9bcf09742ebc11e0bb4e424c648c00e9b9076'
ZSYM=prev.PROV;FLOOR='native_linux_blk_bytes_to_sectors_u32_v1';END='native_linux_blk_sector_end_u64_v1';CALL='native_linux_blk_zone_unit_direct_values_v1'
U32,U64=prev.U32,prev.U64;run,sha=prev.run,prev.sha;req=prev.req
def link(b,label,objects,sym=CALL):
    so=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objects]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode();f=getattr(C.CDLL(str(so)),sym);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original','log-provider','bit-provider'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==prev.old.geo.PIN
    source=SRC.read_bytes();zp=prev.PROVSRC.read_bytes();up=UNIT.read_bytes();lp=a.log_provider.read_bytes();bp=a.bit_provider.read_bytes()
    assert sha(zp)==ZSHA and sha(up)==USHA and H.sha1(b'blob '+str(len(up)).encode()+b'\0'+up).hexdigest()==UBLOB
    for raw,(_,blob,src,_) in zip((lp,bp),prev.external_pins):assert sha(raw)==src and H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==blob
    sources=[source,zp,up,lp,bp]
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);sets=[]
        for tag in ('a','b'):
            objs=[b/(tag+str(i)+'.o') for i in range(5)]
            for obj,raw in zip(objs,sources):prev.old.compile(comp,raw,obj)
            sets.append(objs)
        x,y=sets;assert all(o.read_bytes()==p.read_bytes() for o,p in zip(x,y))
        for obj,pin in zip(x[1:],(ZOBJ,UOBJ,prev.external_pins[0][3],prev.external_pins[1][3])):assert sha(obj.read_bytes())==pin
        expects=[{ZSYM:2,FLOOR:1,END:1},{prev.LOG:1},{},{prev.BIT:1,prev.FLS64:1},{}]
        for obj,syms in zip(x,expects):
            rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==sum(syms.values()) and all(rel.count(k)==v for k,v in syms.items())
            assert {line.split()[-1] for line in run(['nm','-u',obj]).decode().splitlines()}==set(syms)
        f=link(b,'forward',x);g=link(b,'reverse',y[::-1]);oldobj=b/'previous.o';prev.old.compile(comp,prev.CALLSRC.read_bytes(),oldobj);assert sha(oldobj.read_bytes())==OLD
        old=link(b,'old',[oldobj,x[1],x[3],x[4]],prev.CALL)
        funcs=req.validate(a.original);orig=[req.oracle(b,funcs,opt) for opt in ('O0','O2')];prev.old.geo.validate(a.original/'blkdev.h')
        rows=[];chunks=[0,1,2,3,4,5,7,8,9,511,512,513,1<<31,U32];positions=[0,1,511,512,513,U32,U32+1,U64-1,U64];sizes=[0,1,511,512,513,4096,U32]
        for c in chunks:
            for s0 in sorted(set(positions+[max(c-1,0),c,c+1])):
                for cap in sorted(set([0,1,s0,(s0+c)&U64,(s0+c+1)&U64,U64])):
                    for size in sizes:
                        for zoned in (0,1):
                            if c or not zoned:rows.append((s0,c,cap,13,7,size,zoned))
        rng=random.Random(0x20AE)
        for _ in range(15000):rows.append((rng.randrange(1<<64),rng.randrange(1,1<<32),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(2)))
        d=H.sha256();endcalls=0;wraps=0
        for i,row in enumerate(rows):
            expected=req.model(*row);assert all(req.cref(c,row)==expected for c in orig);assert all(req.call(fn,row,skew=i%8)==(0,expected) for fn in (f,g,old))
            d.update(struct.pack('<10Q',*row,*expected));endcalls+=row[5]//512!=0;wraps+=row[0]+row[5]//512>U64
        assert d.hexdigest()==prev.old_transcript and wraps>0
        for i,sym in ((1,ZSYM),(2,FLOOR),(3,prev.LOG),(4,prev.BIT)):
            r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',*[obj for j,obj in enumerate(x) if i!=j]],capture_output=True);assert r.returncode!=0 and sym.encode() in r.stderr
        # Two actual wrong-unit object mutations reveal the two different call sites.
        mutants=[(b'shift:u32 = const() {"value":9}',b'shift:u32 = const() {"value":8}',(511,512,4096,512,128,512,1)),(b'result:u64 = int.add.wrap(sector,wide)',b'result:u64 = int.sub.wrap(sector,wide)',(512,512,4096,512,128,512,1))]
        for i,(needle,replacement,w) in enumerate(mutants):
            assert up.count(needle)==1;wrong=b/('wrong-unit'+str(i)+'.o');prev.old.compile(comp,up.replace(needle,replacement),wrong);objs=x[:];objs[2]=wrong;bad=link(b,'bad'+str(i),objs)
            assert req.call(bad,w)!=(0,req.model(*w))
            empty=(w[0],w[1],w[2],w[3],w[4],0,w[6]);assert req.call(bad,empty)==(0,req.model(*empty))
        invalid=[(0,0,0,0,0,0,1),(0,1,0,0,0,0,2)]
        for row in invalid:
            for fn in (f,g):assert req.call(fn,row)==(prev.ERR,None) and req.call(fn,row,il=55)==(prev.ERR,None)
        badtype=source.replace(b'(u32) -> (u32)',b'(u32) -> (u64)',1);r=S.run([str(comp)],input=badtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'ordinary copied zone geometry composed with typed byte-sector and endpoint primitives','comparison_rows':len(rows),'historical_transcript_exact':True,'transcript_sha256':d.hexdigest(),'endpoint_call_rows':endcalls,'endpoint_wrap_rows':wraps,'compiler_sha256':prev.old.geo.PIN,'caller_source_sha256':sha(source),'caller_object_sha256':sha(x[0].read_bytes()),'historical_caller_object_sha256':OLD,'zone_provider_repository_commit':ZHEAD,'zone_provider_source_sha256':ZSHA,'zone_provider_object_sha256':ZOBJ,'unit_provider_repository_commit':UHEAD,'unit_provider_git_blob':UBLOB,'unit_provider_source_sha256':USHA,'unit_provider_object_sha256':UOBJ,'external_log_provider_pin':prev.external_pins[0],'external_bit_provider_pin':prev.external_pins[1],'actual_objects':5,'caller_relocations':4,'direct_relocations':7,'cold_objects_identical':True,'original_profiles':['O0','O2'],'missing_provider_link_refusals':4,'same_symbol_wrong_unit_provider_mutations_detected':2,'wrong_endpoint_empty_bypass':True,'adapter_no_write_refusals':8,'typed_mismatch_refused':True,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
