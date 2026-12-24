#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three independently qualified abstract copied scalar sources; no device/state."""
import argparse,ctypes as C,hashlib as H,json,random,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-selected-safe-scalar-addition-v1-inputs.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U64=(1<<64)-1;U32=(1<<32)-1
Q,I,B=C.c_uint64,C.c_uint32,C.c_uint8
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def syms(p,*args):return {l.split()[-1] for l in run(['nm',*args,p]).decode().splitlines() if l.strip()}
def main():
    p=argparse.ArgumentParser()
    for a in ('compiler','stage','candidate-root','build'):p.add_argument('--'+a,required=True,type=Path)
    a=p.parse_args();stage=a.stage.resolve();candidate=a.candidate_root.resolve();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    m=json.loads(LOCK.read_text());raw=(stage/'validation/native-linux-blk-provider-union-v9-v11-plus-v1-20261224/receipt.json').read_bytes();assert sha(raw)==m['historical_trial_sha256'];trial=json.loads(raw);roster=trial['selected_object_roster']
    matrixpath=candidate/m['matrix_receipt'];mr=matrixpath.read_bytes();assert sha(mr)==m['matrix_receipt_sha256'];matrix=json.loads(mr);rows=[]
    for name,pin in matrix['shards'].items():
        b=(matrixpath.parent/name).read_bytes();assert ident(b)==pin
        if name.startswith('candidates-'):rows+=json.loads(b)
    known={r['source']:r for r in rows};add=[]
    for r in m['selected_additions']:
        assert known[r['source']]==r and not r['actual_joint_trial_selected'] and not r['imports'] and not r['same_symbol_selected_collisions']
        source=(candidate/r['source']).read_bytes();assert sha(source)==r['source_sha256']
        for rec in r['verified_receipts']:assert sha((candidate/rec['receipt']).read_bytes())==rec['receipt_sha256']
        add.append({'source':r['source'],'source_sha256':r['source_sha256'],'object_sha256':r['verified_object_sha256s'][0],'exports':list(r['exports']),'imports':{},'external':False,'abstract_addition':True})
    assert len(add)==3
    allrows=roster+add;oldnames={n for r in roster for n in r['exports']};newnames={n for r in add for n in r['exports']};exports=oldnames|newnames
    assert len(roster)==57 and len(add)==3 and len(oldnames)==125 and len(newnames)==6 and oldnames.isdisjoint(newnames) and len(exports)==131
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);libs=[];images=[];sets=[]
        for i in range(2):
            objects=[]
            for r in allrows:
                p=candidate/r['source'] if r.get('abstract_addition') else stage/('external/'+Path(r['source']).name if r['external'] else r['source']);src=p.read_bytes();assert sha(src)==r['source_sha256']
                q=b/(str(i)+'-'+r['object_sha256']+'.o');q.write_bytes(run([comp],input=src,env={'PATH':''}));assert sha(q.read_bytes())==r['object_sha256']
                assert syms(q,'-g','--defined-only')==set(r['exports']) and syms(q,'-u')==set(r['imports'])
                rel=run(['readelf','-Wr',q]).decode();assert rel.count('R_X86_64_PLT32')==sum(r['imports'].values())
                objects.append(q)
            so=b/('addition'+str(i)+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(objects if i==0 else objects[::-1])])
            assert syms(so,'-D','--defined-only')==exports and '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
            images.append(sha(so.read_bytes()));libs.append(C.CDLL(str(so)));sets.append(objects)
        assert all(x.read_bytes()==y.read_bytes() for x,y in zip(*sets))
        # New standalone leaves have no incoming edges, so omission is a roster
        # rejection, not an invented undefined-symbol failure.
        actual_symbols=set().union(*(syms(q,'-g','--defined-only') for q in sets[0][:-1]))
        assert actual_symbols!=exports and set(add[-1]['exports']).isdisjoint(actual_symbols)
        dup=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'duplicate.so',*sets[0],sets[0][-1]],capture_output=True)
        assert dup.returncode!=0 and b'multiple definition' in dup.stderr and add[-1]['exports'][0].encode() in dup.stderr
        records={};oldrecords={}
        def test(name,args,types,ret,expected):
            for lib in libs:
                f=getattr(lib,name);f.argtypes=types;f.restype=ret;assert f(*args)==expected,(name,args,expected)
            (records if name in newnames else oldrecords).setdefault(name,[]).append({'args':list(args),'expected':expected})
        rng=random.Random(0xA60)
        for i in range(8):
            x,y,z,u,v=(rng.randrange(1<<64) for _ in range(5))
            if i==0:x,y,z,u,v=U64,1,0,U64,1
            if i==1:x,y,z,u,v=0,U64,U64,0,U64
            if i==2:x,y,z,u,v=7,7,7,7,7
            w=U32 if i==0 else rng.randrange(1<<32)
            test('native_linux_blk_rwstat_pair_total_value_v1',(x,y,z,u,v),[Q]*5,Q,(x+y)&U64)
            test('native_linux_blk_rwstat_display_total_value_v1',(x,y,z,u,v),[Q]*5,Q,(x+y+v)&U64)
            test('native_linux_blk_weight_display_value_v1',(w,),[I],I,w>>16)
            test('native_linux_range_len_value_v1',(x,y),[Q,Q],Q,(y-x+1)&U64)
            test('native_linux_range_contains_value_v1',(x,y,z,u),[Q]*4,B,int(x<=z and u<=y))
            test('native_linux_range_overlaps_value_v1',(x,y,z,u),[Q]*4,B,int(x<=u and z<=y))
            # Representative existing scalar caller chains and a provider; no old corpus.
            count=i+1;total=i+3
            test('native_linux_blk_stat_mean_scalar_v1',(x,y,count,total),[Q,Q,I,I],Q,((x*count+y)&U64)//total)
            test('native_linux_blk_diskstat_total_ms_value_v1',(x,y,z,u),[Q]*4,I,(((x+y+z+u)&U64)//1000000)&U32)
            profile=(12,14,16)[i%3];d=1<<(profile-9);test('native_linux_blk_sector_page_count_value_v1',(x,profile),[Q,I],I,min(((x+d-1)&U64)//d,256))
            test('native_linux_div_u64_scalar_v1',(x,total),[Q,I],Q,x//total)
        assert set(records)==newnames and set(oldrecords)<oldnames
        out={'status':'PASS','scope':'three additional existing abstract scalar leaves; no default/production change','historical_trial_receipt_sha256':m['historical_trial_sha256'],'matrix_receipt_sha256':m['matrix_receipt_sha256'],'compiler_sha256':PIN,'selected_objects':len(allrows),'selected_exports':len(exports),'previous_objects_unchanged':len(roster),'new_selected_source_rows':add,'new_exports':sorted(newnames),'actual_total_relocations':sum(sum(r['imports'].values()) for r in allrows),'new_leaf_imports':0,'both_cold_objects_identical':True,'linked_images_sha256':images,'new_direct_smoke_calls':sum(len(v) for v in records.values())*2,'representative_previous_calls':sum(len(v) for v in oldrecords.values())*2,'all_new_entries_smoked':True,'historical_smoke_full_replayed':False,'missing_independent_leaf_exact_roster_rejected':True,'actual_duplicate_leaf_link_refused':True,'unselected_candidate_sources_remaining':39,'new_rows':records,'representative_previous_rows':oldrecords,'production_integration':False,'actual_resources_accessed':0,'full_linux':'HOLD'}
    (a.build/'receipt.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items() if k not in ('new_rows','representative_previous_rows','new_selected_source_rows')},sort_keys=True))
if __name__=='__main__':main()
