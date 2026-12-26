#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small two-consumer ordinary joint, one exact selected shared byte provider."""
import argparse,ctypes as C,hashlib as H,json,re,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-fast-unaligned-copied-consumer-joint-v1-inputs.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21;BAD=1<<63
P,Q,Z=C.c_void_p,C.c_uint64,C.c_size_t
def sha(b):return H.sha256(b).hexdigest()
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def syms(p,*args):return {l.split()[-1] for l in run(['nm',*args,p]).decode().splitlines() if l.strip()}
def abi(raw):
    s=raw.decode();names=[x.strip() for x in re.search(r'^exports\(([^)]*)\)',s,re.M).group(1).split(',')];all={}
    def split(x):return [v.strip() for v in x.split(',') if v.strip()]
    for m in re.finditer(r'^(fn|import)\s+(\w+)\(([^)]*)\)\s*->\s*\(([^)]*)\)\s*effects\(([^)]*)\)',s,re.M):
        k,n,p,r,e=m.groups();all[(k,n)]=([v.split(':')[-1].strip() for v in split(p)],split(r),sorted(split(e)))
    return {n:all[('fn',n)] for n in names},{n:v for (k,n),v in all.items() if k=='import'}
def bind(lib,n,types,ret=Q):
    f=getattr(lib,n);f.argtypes=types;f.restype=ret;return f
def stat_model(row,lat=False):
    if lat:
        mode,mean,mn,mx,count,batch,sm,sn,sx,sc,sb=row
    else:mode,mean,mn,mx,count,batch,sm,sn,sx,sc,sb,val=row
    if mode==0:return 0,U64,0,0,0
    if lat and mode==2:return 0,0,0,0,0
    if lat and mode==3:return (mean+sm)&U64,(mn+sn)&U64,0,0,0
    if not lat and mode==1:return mean,min(mn,val),max(mx,val),(count+1)&U32,(batch+val)&U64
    total=(count+sc)&U32
    return (((sb+mean*count)&U64)//total,min(mn,sn),max(mx,sx),total,batch) if total>count else (mean,mn,mx,count,batch)
def stat_call(lib,n,row,il=None):
    raw=struct.pack('<'+'Q'*len(row),*row);i=C.create_string_buffer(b'\x81'*19+raw+b'\x61'*32);o=C.create_string_buffer(b'\xaa'*96);i0,o0=bytes(i),bytes(o)
    r=bind(lib,n,[P,Z,P,Z])(C.addressof(i)+19,len(raw) if il is None else il,C.addressof(o)+17,40);z=bytes(o);assert bytes(i)==i0 and z[:17]==o0[:17] and z[57:]==o0[57:]
    if r:assert z==o0;return r,None
    return r,struct.unpack('<5Q',z[17:57])
def model_search(vals,key,sign):
    def order(v):return v^(1<<63) if sign else v
    lo,hi=0,len(vals)
    while lo<hi:
        mid=(lo+hi)//2;v=order(vals[mid]);k=order(key)
        if v==k:return mid*8
        if v<k:lo=mid+1
        else:hi=mid
    return U64
def array_call(lib,n,vals,key,search=False,pair=False):
    raw=struct.pack('<'+'Q'*len(vals),*vals);data=C.create_string_buffer(b'\x85'*17+raw+b'\x71'*13);before=bytes(data);p=C.addressof(data)+17
    f=bind(lib,n,[P,Z,Q,Q] if search or pair else [P,Z,Q]);r=f(p,len(raw),len(vals),key) if search or pair else f(p,len(raw),len(vals));z=bytes(data)
    assert z[:17]==before[:17] and z[17+len(raw):]==before[17+len(raw):]
    if search:assert z==before
    return r,struct.unpack('<'+'Q'*len(vals),z[17:17+len(raw)])
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','workspace','stat-receipt','sort-receipt','build'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();comp=a.compiler.resolve();a.build.mkdir(parents=True,exist_ok=True);assert sha(comp.read_bytes())==PIN
    m=json.loads(LOCK.read_text());ss=a.stat_receipt.read_bytes();so=a.sort_receipt.read_bytes();assert sha(ss)==m['stat_semantic_receipt_sha256'] and sha(so)==m['sort_semantic_receipt_sha256'];sj=json.loads(ss);lj=json.loads(so);assert sj['histories_exact'] and lj['new_fast_semantic']['full_historical_streams_exact']
    rows=m['shared_exact_caller_objects']+[m['variants']['fast']];regular=m['variants']['regular'];owners={}
    for r in rows:
        raw=(a.workspace/r['stage']/r['path']).read_bytes();assert sha(raw)==r['source_sha256'];r['raw']=raw;r['exports_abi'],r['imports_abi']=abi(raw)
        assert set(r['imports_abi'])==set(r['import_relocations'])
        for k,v in r['exports_abi'].items():assert k not in owners;owners[k]=(r['module'],v)
    fast=rows[-1];regraw=(a.workspace/regular['stage']/regular['path']).read_bytes();assert sha(regraw)==regular['source_sha256'] and abi(regraw)[0]==fast['exports_abi'] and len(fast['exports_abi'])==20
    edges=[]
    for r in rows:
        for k,v in r['imports_abi'].items():
            provider,contract=owners[k];assert v==contract;edges.append({'caller':r['module'],'provider':provider,'symbol':k,'typed_signature':v,'relocations':r['import_relocations'].count(k)})
    assert len(rows)==8 and len(owners)==31 and sum(e['relocations'] for e in edges)==47
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);sets=[];libs=[];images=[]
        for i in range(2):
            paths={}
            for r in rows:
                q=b/(str(i)+'-'+r['module']+'.o');q.write_bytes(run([comp],input=r['raw'],env={'PATH':''}));assert sha(q.read_bytes())==r['object_sha256']
                assert syms(q,'-g','--defined-only')==set(r['exports_abi']) and syms(q,'-u')==set(r['imports_abi'])
                rel=run(['readelf','-Wr',q]).decode();assert rel.count('R_X86_64_PLT32')==len(r['import_relocations']) and all(rel.count(k)==r['import_relocations'].count(k) for k in r['imports_abi'])
                paths[r['module']]=q
            seq=list(paths.values());p0=b/('joint'+str(i)+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',p0,*(seq if i==0 else seq[::-1])]);assert syms(p0,'-D','--defined-only')==set(owners) and '(NEEDED)' not in run(['readelf','-Wd',p0]).decode();libs.append(C.CDLL(str(p0)));images.append(sha(p0.read_bytes()));sets.append(paths)
        assert all(sets[0][n].read_bytes()==sets[1][n].read_bytes() for n in sets[0])
        dig=H.sha256();statcalls=arraycalls=0;neg=0
        sn='native_linux_blk_stat_access_shared_values_v1';ln='native_linux_blk_iolatency_access_shared_values_v1'
        rng=random.Random(0x438440)
        arrays=[[],[BAD],[1,256],[U64,0,BAD,BAD],[7,7,7,7],[1,2,3,4,5],[5,4,3,2,1],[rng.randrange(1<<64) for _ in range(17)]]
        for i,z in enumerate(arrays):
            n=U64 if i%2 else BAD;count=U32 if i%3==0 else i+1;sc=i+1
            sr=(i%3,n,1,8,count,9,99,0,10,sc,n,0);lr=(i%4,n,1,8,count,9,99,0,10,sc,n)
            for lib in libs:
                assert stat_call(lib,sn,sr)==(0,stat_model(sr)) and stat_call(lib,ln,lr)==(0,stat_model(lr,True));statcalls+=2
                for sign in (0,1):
                    suffix='s64' if sign else 'u64';expected=tuple(sorted(z,key=lambda n:n^(1<<63) if sign else n));key=z[-1] if z and i%2 else 42;hit=model_search(expected,key,sign)
                    assert array_call(lib,'native_linux_sort_'+suffix+'_v1',z,key)==(0,expected)
                    assert array_call(lib,'native_linux_bsearch_'+suffix+'_v1',expected,key,search=True)==(hit,expected)
                    assert array_call(lib,'native_linux_sort_bsearch_'+suffix+'_v1',z,key,pair=True)==(hit,expected)
                    arraycalls+=3;dig.update(struct.pack('<Q'+'Q'*len(expected),hit,*expected))
                dig.update(struct.pack('<10Q',*stat_model(sr),*stat_model(lr,True)))
        for lib in libs:
            assert stat_call(lib,sn,sr,95)==(ERR,None) and stat_call(lib,ln,lr,87)==(ERR,None);neg+=2
            for suffix in ('u64','s64'):
                assert bind(lib,'native_linux_sort_'+suffix+'_v1',[P,Z,Q])(None,0,1)==0
                assert bind(lib,'native_linux_bsearch_'+suffix+'_v1',[P,Z,Q,Q])(None,0,0,1)==U64
                assert bind(lib,'native_linux_sort_bsearch_'+suffix+'_v1',[P,Z,Q,Q])(None,0,2,1)==BAD;neg+=3
        paths=sets[0];name=fast['module'];reg=b/'regular.o';reg.write_bytes(run([comp],input=regraw,env={'PATH':''}));assert sha(reg.read_bytes())==regular['object_sha256']
        for label,seq,needle in [('missing',[v for k,v in paths.items() if k!=name],b'undefined reference'),('both',[*paths.values(),reg],b'multiple definition')]:
            x=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/(label+'.so'),*seq],capture_output=True);assert x.returncode and needle in x.stderr and b'native_linux_get_unaligned_le64_v1' in x.stderr and b'native_linux_put_unaligned_le64_v1' in x.stderr
        src=fast['raw'];start=src.index(b'fn get_le64_unrolled(');end=src.index(b'\nend\n',start);part=src[start:end];needle=b'shift0:u64 = const() {"value":0}';assert part.count(needle)==1
        bad=b/'bad.o';bad.write_bytes(run([comp],input=src[:start]+part.replace(needle,b'shift0:u64 = const() {"value":8}')+src[end:],env={'PATH':''}));assert sha(bad.read_bytes())!=fast['object_sha256'] and syms(bad,'-g','--defined-only')==set(fast['exports_abi'])
        wrong=b/'wrong.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',wrong,*[bad if n==name else p for n,p in paths.items()]]);bl=C.CDLL(str(wrong))
        sw=(2,7,1,8,5,9,99,0,10,2,12,0);lw=(1,4,1,8,2,9,0,0,12,2,5)
        assert stat_call(bl,sn,sw)!=(0,stat_model(sw)) and stat_call(bl,ln,lw)!=(0,stat_model(lw,True)) and array_call(bl,'native_linux_bsearch_u64_v1',[1,256],1,search=True)[0]!=0
        out={'status':'PASS','scope':'small joint of two existing ordinary copied consumer families with one optional provider; no default change','prior_stat_semantic_receipt_sha256':sha(ss),'prior_sort_semantic_receipt_sha256':sha(so),'compiler_sha256':PIN,'selected_objects':8,'exports':31,'typed_edges':edges,'actual_relocations':47,'selected_fast_object_sha256':fast['object_sha256'],'unselected_regular_object_sha256':regular['object_sha256'],'all_twenty_typed_provider_exports_same':True,'object_identities':[{k:v for k,v in r.items() if k not in ('raw','exports_abi','imports_abi')} for r in rows],'cold_objects_exact':True,'forward_reverse_actual_link_sha256s':images,'actual_copied_stat_calls':statcalls,'actual_copied_array_calls':arraycalls,'actual_shape_or_noaccess_refusals':neg,'actual_missing_provider_link_refused':True,'actual_duplicate_provider_link_refused':True,'same_symbol_wrong_getter_detected_both_stat_callers_and_array_search':True,'transcript_sha256':dig.hexdigest(),'historical_full_corpora_replayed':False,'host_benchmark_repeated':False,'production_integration':False,'full_linux':'HOLD'}
    (a.build/'receipt.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items() if k not in ('typed_edges','object_identities')},sort_keys=True))
if __name__=='__main__':main()
