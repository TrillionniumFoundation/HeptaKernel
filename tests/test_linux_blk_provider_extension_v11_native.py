#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small separate ordinary copied-value subset; no v9/v10 full regression."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_utfseven_v1_native as utf
import test_linux_blk_ldm_number_v1_native as ldm
import test_linux_blk_eod_values_v1_native as eod
import test_linux_blk_ioc_display_values_v1_native as display
import test_linux_blk_ioc_count_values_v1_native as counts
import test_linux_blk_vtoc_geometry_v1_native as vtoc
import test_linux_blk_diskstat_units_v1_native as diskstat
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-provider-extension-v11.json';U32,U64=(1<<32)-1,(1<<64)-1;PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
sha=lambda b:H.sha256(b).hexdigest()
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def check(ok,why):
    if not ok:raise ValueError(why)
def syms(path,*args):
    return {x.split()[-1] for x in run(['nm',*args,path]).decode().splitlines()}
def validate(entries,paths):
    check(set(paths)=={e['object_id'] for e in entries},'object roster');exports={}
    for e in entries:
        for sym in e['exports']:
            check(sym not in exports,'duplicate export');exports[sym]=e['object_id']
    for e in entries:
        obj=paths[e['object_id']];check(sha(obj.read_bytes())==e['object_sha256'],'object identity');check(syms(obj,'-g','--defined-only')==set(e['exports']),'export roster');check(syms(obj,'-u')==set(e['imports']),'import roster')
        rel=run(['readelf','-Wr',obj]).decode();check(rel.count('R_X86_64_PLT32')==sum(e['imports'].values()),'relocation count')
        for k,n in e['imports'].items():check(k in exports and rel.count(k)==n,'relocation identity')
    return exports
B=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];Q=C.c_uint64;I=C.c_uint32;H16=C.c_uint16;B8=C.c_uint8
ABI=[
 ('native_linux_blk_utfseven_v1',B,Q),('native_linux_blk_ldm_number_direct_v1',B,Q),('native_linux_blk_vtoc_geometry_direct_v1',B,Q),
 ('native_linux_blk_eod_values_v1',[Q,Q,I],Q),('native_linux_blk_ioc_vrate_display_v1',[Q],Q),('native_linux_blk_ioc_ppm_display_v1',[I],Q),
 ('native_linux_blk_ioc_missed_ppm_value_v1',[I,I],I),('native_linux_blk_ioc_done_count_value_v1',[I]*4,I),
 ('native_linux_blk_latency_min_us_value_v1',[Q],Q),('native_linux_blk_latency_avg_us_value_v1',[Q],Q),('native_linux_blk_latency_win_ms_value_v1',[Q],Q),
 ('native_linux_blk_cchh_scalar_v1',[H16,H16,B8,B8],Q),('native_linux_blk_cchhb_scalar_v1',[H16,H16,B8,B8,B8],Q),
 ('native_linux_blk_sector_bytes_display_value_v1',[I],Q),('native_linux_blk_sector_kb_display_value_v1',[I],Q),('native_linux_blk_page_kb_display_value_v1',[Q,I],Q),
 ('native_linux_blk_diskstat_single_ms_value_v1',[Q],I),('native_linux_blk_diskstat_total_ms_value_v1',[Q]*4,I)]
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','build','unaligned','ctype','div64','div'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();lock=json.loads(LOCK.read_text());entries=lock['entries'];comp=a.compiler.resolve();check(sha(comp.read_bytes())==PIN==lock['compiler_sha256'],'compiler')
    sources={}
    for e in entries:
        path=getattr(a,e['external_provider']) if 'external_provider' in e else ROOT/e['source'];raw=path.read_bytes();check(sha(raw)==e['source_sha256'],'source SHA')
        if 'external_provider' in e:check(H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==e['git_blob'],'external blob')
        sources[e['object_id']]=raw
    a.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);sets=[]
        for n in range(2):
            paths={}
            for key,raw in sources.items():
                p=b/(str(n)+'-'+key+'.o');p.write_bytes(run([comp],input=raw,env={'PATH':''}));paths[key]=p
            exports=validate(entries,paths);sets.append(paths)
        assert all(sets[0][k].read_bytes()==sets[1][k].read_bytes() for k in sources)
        missing=[];controls=[]
        for provider in sorted({exports[sym] for e in entries for sym in e['imports']}):
            imported={sym for e in entries for sym in e['imports'] if exports[sym]==provider};paths={k:v for k,v in sets[0].items() if k!=provider}
            r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',*paths.values()],capture_output=True);assert r.returncode!=0 and any(sym.encode() in r.stderr for sym in imported)
            missing.append({'provider':provider,'referenced_symbols':sorted(imported),'all_consumers':sorted(e['object_id'] for e in entries if imported&set(e['imports']))})
            try:validate(entries,paths)
            except ValueError:controls.append('missing:'+provider)
            else:raise AssertionError(provider)
            p=dict(sets[0]);p[provider]=next(v for k,v in p.items() if k!=provider)
            try:validate(entries,p)
            except ValueError:controls.append('wrong-object:'+provider)
            else:raise AssertionError(provider)
        key='linux_blk_vtoc_geometry_scalar_v1';source=sources[key];needle=b'shift:u64 = const() {"value":12}';assert source.count(needle)==1;mut=b/'wrong-geometry.o';mut.write_bytes(run([comp],input=source.replace(needle,b'shift:u64 = const() {"value":11}'),env={'PATH':''}))
        assert syms(mut,'-g','--defined-only')==set(next(e['exports'] for e in entries if e['object_id']==key));p=dict(sets[0]);p[key]=mut
        try:validate(entries,p)
        except ValueError:controls.append('same-symbol-wrong-geometry')
        else:raise AssertionError(key)
        funcs=[];libs=[]
        for i,paths in enumerate(sets):
            seq=list(paths.values());so=b/('set'+str(i)+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(seq if i==0 else seq[::-1])])
            assert syms(so,'-D','--defined-only')==set(exports) and '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
            lib=C.CDLL(str(so));fs=[]
            for name,args,ret in ABI:
                f=getattr(lib,name);f.argtypes=args;f.restype=ret;fs.append(f)
            funcs.append(fs);libs.append(so)
        rng=random.Random(0xE11);rows=1000;calls=0;digest=H.sha256()
        for i in range(rows):
            uc=rng.randbytes(2*(i%65));w=i%256;lr=bytes([w])+rng.randbytes(w if 1<=w<=8 else 0)
            vr=(rng.randrange(1<<16),rng.randrange(1<<16),rng.randrange(256),rng.randrange(256),rng.randrange(256));cc,hh,bb,heads,sectors=vr
            a1=rng.randrange(1<<64);a2=rng.randrange(1<<64);a3=rng.randrange(1<<64);a4=rng.randrange(1<<64);c1,c2,c3,c4=(rng.randrange(1<<32) for _ in range(4));page=(12,14,16)[i%3]
            vg=vtoc.model(*vr);buffers=[(utf.call,uc,utf.model(uc)),(ldm.call,lr,ldm.model(lr)),(vtoc.call,vr,vg)]
            for j,(call,row,expected) in enumerate(buffers):
                for fs in funcs:assert call(fs[j],row,skew=i%8)==(0,expected);calls+=1
                for v in ((row,) if isinstance(row,bytes) else row)+((expected,) if isinstance(expected,bytes) else expected):digest.update(struct.pack('<Q',len(v))+v if isinstance(v,bytes) else struct.pack('<Q',v))
            ed=(a1,a2,c1);total=(a1,a2,a3,a4);dmodel=diskstat.model(total)
            cases=[(ed,eod.model(*ed)),((a1,),display.rate(a1)),((c1,),display.ppm(c1)),((c1,c2),counts.model(c1,c2)),((c1,c2,c3,c4),(c1+c2+c3+c4)&U32),((a1,),a1//1000),((a2,),a2//1000),((a3,),a3//1000000),((cc,hh,heads,sectors),vg[0]),((cc,hh,bb,heads,sectors),vg[1]),((c1,),c1*512),((c2,),c2//2),((a1,page),(a1*2**(page-10))&U64),((a4,),dmodel[3]),(total,dmodel[4])]
            for j,(args,expected) in enumerate(cases,3):
                for fs in funcs:assert fs[j](*args)==expected,(ABI[j][0],args);calls+=1
                digest.update(struct.pack('<'+'Q'*(len(args)+1),*args,expected))
        receipt={'status':'PASS','scope':'separate post-v10 ordinary copied-value extension only','compiler_sha256':PIN,'lock_sha256':sha(LOCK.read_bytes()),'exact_objects':len(entries),'exact_exports':len(exports),'actual_direct_relocations':sum(sum(e['imports'].values()) for e in entries),'cold_object_sets_identical':True,'prelink_controls':controls,'actual_missing_provider_link_controls':missing,'copied_rows_per_entry':rows,'actual_tested_internal_exports':len(ABI),'actual_native_entry_calls':calls,'forward_link_sha256':sha(libs[0].read_bytes()),'reverse_link_sha256':sha(libs[1].read_bytes()),'transcript_sha256':digest.hexdigest(),'v9_v10_union_replay':False,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
