#!/usr/bin/env python3
"""Only previously approved 92+15 ordinary value object metadata; no linking or executing input objects."""
import pathlib,hashlib
here=pathlib.Path(__file__).resolve().parent
p192=here.parent/'native-linux-ordinary-math-v23-prelink192-20261224/run.py'
p192_raw=p192.read_bytes();assert hashlib.sha1(b'blob '+str(len(p192_raw)).encode()+b'\0'+p192_raw).hexdigest()=='86283f86f829443a4e8571dbb42cc73d6d5c57ae'
parts=p192_raw.decode().split('observations=[];protected=[];libs={};gates={};gate_receipts={}',1)
assert len(parts)==2
exec(compile(parts[0],str(p192),'exec'),globals())
import ast,subprocess
root_sources,packed_sources,disjoint_cc=map(lambda x:P(x).resolve(),sys.argv[5:8])
assert sha(disjoint_cc.read_bytes())==lock['compiler_sha256']
# Read, never execute, the exact root-approved prior test source and receipt.
root_head='e436f63f77f811ec66cfc6083a1abd73f3b8bbae'
def get(path):return subprocess.check_output(['git','-C',str(root),'show',root_head+':'+path])
root_pin_raw=get('tests/hia_disjoint_ordinary_native_prelink64_v1.py')
assert blob(root_pin_raw)=='758fe4cc7fc06b9c49a64df979b6668f52a9526a'
root_receipt_raw=get('validation/hia-disjoint-ordinary-native-prelink64-v1-20261224/receipt.json')
assert blob(root_receipt_raw)=='69c5d5e5e3cf65fb0b3c6586c335e54a856c3412' and sha(root_receipt_raw)=='fa0018002cefa32bd94bc1b550ce83279aed053ced4e7966bbbc7560b6218a77'
root_receipt=json.loads(root_receipt_raw)
assert root_receipt['root_owned_exact_objects']==15 and root_receipt['disjoint_compiler_sha256']==lock['compiler_sha256']
assign=[x for x in ast.parse(root_pin_raw).body if isinstance(x,ast.Assign) and any(isinstance(z,ast.Name) and z.id=='PINS' for z in x.targets)]
assert len(assign)==1
root_pins=ast.literal_eval(assign[0].value)
assert len(root_pins)==15
old_roster={r['name']:r for r in root_receipt['source_roster'] if r['name'] in root_pins};assert set(old_roster)==set(root_pins)
math_index=here.parent/'native-linux-ordinary-math-v23-prelink192-20261224/receipt-index.json'
assert blob(math_index.read_bytes())=='7ffdf33c8e604c46cf55a97e3b70dede6c84c1c2'
math_receipt=subprocess.check_output([sys.executable,str(here.parent/'native-linux-ordinary-math-v23-prelink192-20261224/reconstruct.py')])
assert sha(math_receipt)=='ceaf6addd04bd941605b155355e2372d1c3900ade8451392d4c133bd98131abb'
math_receipt=json.loads(math_receipt)
# Only explicitly enumerated source files, no directory expansion/unknown object.
root_rows=[];root_objs=[];root_meta=[]
for name,(sh,ob) in root_pins.items():
    h=old_roster[name];assert h['source_sha256']==sh and h['object_sha256']==ob and h['meta']['cold_equal'] is True
    packed=name.startswith('hia_ordinary_packed_pair_')
    p=(packed_sources if packed else root_sources)/(name+'.hepta')
    src=p.read_bytes();assert sha(src)==sh
    if packed:
        # These two sources are directly tracked in the exact root prior tree.
        assert get('src/'+name+'.hepta')==src
    def compile_once():
        r=subprocess.run([str(disjoint_cc)],input=src,env={'PATH':''},capture_output=True,timeout=30)
        assert r.returncode==0 and sha(r.stdout)==ob and sha(r.stderr)==h['meta']['stderr_sha256']
        return r.stdout
    a,b=compile_once(),compile_once();assert a==b and len(a)==h['bytes']
    rec,rel=records(a);assert rel==h['meta']['typed_plt32']
    root_objs.append(a);root_meta.append(rec)
    root_rows.append({'ordinal':92+len(root_rows),'name':name,'source_sha256':sh,'source_blob':blob(src),'object_sha256':ob,'object_bytes':len(a),'two_cold_objects_exact_prior_hash':True,'imports':sorted(n for k,n,*_ in rec if k==1),'exports':sorted(n for k,n,*_ in rec if k==2),'relocations':rel})
assert sha(disjoint_cc.read_bytes())==lock['compiler_sha256']
math_exports={n for m in meta for k,n,*_ in m if k==2};math_imports={n for m in meta for k,n,*_ in m if k==1}
root_exports={n for m in root_meta for k,n,*_ in m if k==2};root_imports={n for m in root_meta for k,n,*_ in m if k==1}
assert len(math_exports)==221 and len(root_exports)==23
assert len(root_exports)==sum(k==2 for m in root_meta for k,*_ in m)
assert not math_exports&root_exports and math_imports<=math_exports and root_imports<=root_exports
assert not root_imports&math_exports and not math_imports&root_exports
assert len(objects)==92
objects+=root_objs;meta+=root_meta
full=list(range(107)); math_only=list(range(92)); root_only=list(range(92,107))
base_info,base_deps=oracle(objects)
assert (base_info['objects'],base_info['records'],base_info['exports'],base_info['imports'],base_info['relocations'])==(107,464,244,220,510)
assert all(all((i<92)==(j<92) for j in deps) for i,deps in enumerate(base_deps))
oldroot={r['label']:r for r in root_receipt['actual_gate_observations']}
oldmath={r['name']:r for r in math_receipt['observations']}
assert oldroot['root_forward']['order_oracle']['records']==26 and oldroot['root_forward']['order_oracle']['actual_relocations']==3
observations=[];protected=[];libs={};gates={};gate_receipts={}
shuffle=full.copy();random.Random(442107).shuffle(shuffle)
with tempfile.TemporaryDirectory() as tmp:
    d=P(tmp)
    for key in ('192a','192b','64'):(d/key).mkdir()
    for key,profile in [('192a',profile192),('192b',profile192),('64',profile64)]:
        libs[key],gates[key],gate_receipts[key]=profile.load_gate(d/key,cc)
    assert gate_receipts['192a']==gate_receipts['192b'] and (d/'192a/gate.o').read_bytes()==(d/'192b/gate.o').read_bytes() and (d/'192a/gate.so').read_bytes()==(d/'192b/gate.so').read_bytes()
    def observe(name,ids,key='192a',want=0,overrides=None):
        raws=[(overrides or {}).get(i,objects[i]) for i in ids];payload=bundle(raws);w,s=(576,65536) if key=='64' else (1600,131072)
        assert len(ids)<=192
        status,out,ws,memory=gate_call_guarded(gates[key],payload,output_size=w,scratch_size=s);assert status==want,(name,key,status,want)
        result={'name':name,'profile':key,'object_ordinals':ids,'status':status,'expected':want,'payload':ident(payload),'output':ident(out),'workspace':ident(ws),'memory':memory,'output_unchanged':out==b'\xa5'*w,'workspace_initial_unchanged':ws==b'\x5a'*s}
        if want:
            assert result['output_unchanged']
            if want==2:assert result['workspace_initial_unchanged']
        else:result['oracle']=pos_check(raws,out,ws,w) if key=='64' else verify192(raws,out,ws)
        for view,k,data in [('input','payload',payload),('output','output',out),('scratch','workspace',ws)]:
            m=result['memory'][view];b=bytes.fromhex(m.pop('payload_hex'));assert b==data and ident(b)==result[k];m['payload_sha256']=sha(b)
        observations.append(result)
        return out,result
    # Verify exact prior two isolated acceptance results, not just counts.
    for label,ids in [('forward',math_only),('reverse',math_only[::-1])]:
        out,row=observe('math92-'+label,ids)
        previous=oldmath['all92-'+label]
        assert all(row[k]==previous[k] for k in ('payload','output','workspace','oracle'))
    for label,ids in [('forward',root_only),('reverse',root_only[::-1])]:
        out,row=observe('root15-'+label,ids)
        b,r=observe('root15-'+label+'-old64',ids,'64');prev=oldroot['root_'+label]
        assert r['payload']['sha256']==prev['input_sha256'] and r['output']['sha256']==prev['output_sha256'] and r['workspace']['sha256']==prev['workspace_sha256']
        assert out[:576]==b and out[576:]==bytes(1024)
    for label,ids in [('forward',full),('reverse',full[::-1]),('shuffled',shuffle)]:
        a,ra=observe('all107-'+label,ids);b,rb=observe('all107-'+label+'-cold-repeat',ids,'192b')
        assert a==b and ra['oracle']==rb['oracle'] and ra['workspace']==rb['workspace']
        observe('all107-old64-capacity-'+label,ids,'64',2)
    # Deliberately remove each independent provider in turn; only metadata is seen.
    root_names={r['name']:r['ordinal'] for r in root_rows}
    count=root_names['linux_lz4_count_supplied_values_v1'];lz4=root_names['linux_lz4_supplied_scalar_v1']
    assert lz4 in base_deps[count]
    observe('all107-missing-root-provider',[i for i in full if i!=lz4],want=10)
    observe('all107-missing-math-provider',[i for i in full if i!=74],want=10)
    observe('all107-duplicate-root-provider',full+[lz4],want=9)
    rec=next(z for z in meta[count] if z[0]==1);assert rec[2][0][0]==1 and rec[2][2]==8
    wrong_type,ti=mutate_import(objects[count],'arg0',3);wrong_eff,ei=mutate_import(objects[count],'effect',0)
    observe('all107-wrong-root-type',full,want=8,overrides={count:wrong_type})
    observe('all107-wrong-root-effect',full,want=8,overrides={count:wrong_eff})
    observe('all107-post-controls',full)
    mask=(1<<64)-1
    def nt(key,label,want,ins,outs,ws,h=None):
        p=no_touch_child(gates[key],input_size=ins,output_size=outs,workspace_size=ws,header=h);assert p['actual']==want
        protected.append({'name':label,'profile':key,**p})
    for key in ('192a','192b'):
        nt(key,'output-old64-shape',1,mask,576,131072)
        nt(key,'workspace-old64-shape',1,mask,1600,65536)
        nt(key,'short-input',2,15,1600,131072)
        nt(key,'count193-header-only',2,32,1600,131072,b'HIALVS01'+struct.pack('<Q',193)+bytes(16))
    nt('64','count107-header-only',2,32,576,65536,b'HIALVS01'+struct.pack('<Q',107)+bytes(16))
preserve();budget()
assert all(sha(b)==r['object_sha256'] for b,r in zip(objects[:92],rows))
assert all(sha(b)==r['object_sha256'] for b,r in zip(objects[92:],root_rows))
result={'scope':'Only exact previously qualified 92 math plus 15 root-owned ordinary objects, with explicitly disjoint typed names. Actual neutral metadata gate, no input-object linked output, no candidate code execution, no new operational semantics or kernel/production claim. Prior two isolated receipts exactly preserved. No other object input or unknown sources; only deliberate missing/duplicate/metadata negative controls.',
'root_prior_commit':root_head,'root_prior_pin_script_blob':blob(root_pin_raw),'root_prior_receipt_blob':blob(root_receipt_raw),'root_prior_receipt_sha256':sha(root_receipt_raw),'math_prior_receipt_index_blob':blob(math_index.read_bytes()),'math_source_lock_blob':blob(lockraw),'prior_64_receipt_index_blob':blob(old_index.read_bytes()),'gate_remote_commit':'5a02f6e29d3b6f334760462111fe8ca3a13ac410','gate_source_helper_blob_pins':pins,'new_gate_cold_objects_and_ELFs_identical':True,'root_input_objects_two_cold_recompiles_prior_exact':True,'math_object_cold_archives_exact':True,'root_roster':root_rows,'math_roster':roster,'disjoint_export_and_import_graphs':True,'root_exports':len(root_exports),'math_exports':len(math_exports),'root_imports':len(root_imports),'math_unique_import_names':len(math_imports),'all107_graph':base_info,'observations':observations,'negative_modified_metadata':[ti,ei],'gate_receipts':gate_receipts,'positive_profiles':sum(x['status']==0 for x in observations),'negative_profiles':sum(x['status']!=0 for x in observations),'protected_no_touch':protected,'protected_no_touch_count':len(protected),'old_isolated_outputs_and_workspace_hashes_exact':True,'old_profile_source_locks_unchanged':True}
print(json.dumps(result,sort_keys=True,indent=2))
