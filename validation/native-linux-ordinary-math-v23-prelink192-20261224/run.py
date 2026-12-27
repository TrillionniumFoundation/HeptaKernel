#!/usr/bin/env python3
"""Exact real 92-object ordinary numeric graph metadata admission; no math execution."""
import pathlib,hashlib
here=pathlib.Path(__file__).resolve().parent
prior=here.parent/'native-linux-ordinary-math-v23-prelink64-20261224/run.py'
raw=prior.read_bytes();assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='73aa97adf7634750e6efabc043f60b8a241017dd'
# Reuse the exact previously qualified pure source/object ID, parser, graph,
# oracle and neutral metadata alteration helpers. Do not execute old gate runs.
section=raw.decode().split('observations=[];libraries={};gates={};gate_receipts={}',1)
assert len(section)==2
exec(compile(section[0],str(prior),'exec'),globals())
import ctypes as C,mmap,os,select,signal
pins.update({
'compatibility/hia-view-prelink192-ordinary-lock.json':'b3322ba8678a1a35c39fe868aa7b2ce9913b727d',
'src/hia_view_prelink192.hepta':'db986830cfcba3c7994e9cf2251a3ef956446f0e',
'tools/author_hia_view_prelink192.py':'86c8924b31b3821e39af58f55733819a85ce45ac',
'tools/hia_view_prelink192.py':'b5b11da818a1e5787bee3f28b1ad0c7f2f7fad4d',
'tests/test_hia_view_prelink32.py':'27e2361a2efddf6a5b6755803d125ee629fde9e8',
'tests/test_hia_view_prelink64_ordinary.py':'773443d3c8523bfe0d7897d9d6158906076b4fe9',
'validation/native-hia-view-prelink192-ordinary-v1-20261224/receipt-index.json':'f3fff8b850b8e0dbac41c933da701e93e72be903'})
preserve()
import hia_view_prelink192 as profile192
old_index=here.parent/'native-linux-ordinary-math-v23-prelink64-20261224/receipt-index.json'
assert blob(old_index.read_bytes())=='28372d2554c0d58976472be2bc92e987bbc1a2b8'
# Exact already qualified isolated PROT_NONE control, without importing or
# invoking any other test code from that file.
ntfile=gate_repo/'tests/test_hia_view_prelink32.py'
s=ntfile.read_text();a=s.index('def no_touch_child(');b=s.index('\n\ndef isolated_gate_call(',a)
nt_source=s[a:b]
exec(compile(nt_source,str(ntfile),'exec'),globals())
lock192=profile192.load_lock()
assert lock192['source_sha256']=='fa5018c6b99222ec1e002cc0194abdd1cb54d967f39b1b5b1d0fc3c099c56972'
assert lock192['object_sha256']=='ca45a569b9c0f4a691807a2dc448babefbce10f78912936564161547181fc672'
assert lock192['text_sha256']=='5376f1ba628ab195f273d8b4cbf2f9da02f50e239b01650955dc7d04b8bb00ae'
assert (lock192['object_capacity'],lock192['output_bytes'],lock192['workspace_bytes'])==(192,1600,131072)
def verify192(raws,out,ws):
    info,g=oracle(raws);n=len(raws)
    expected=b'HIALVO01'+struct.pack('<QQQ',n,info['records'],info['relocations'])+struct.pack('<'+'Q'*n,*info['order'])
    assert out==expected+bytes(1600-len(expected))
    matrix=bytearray(192*192)
    for i,c in enumerate(g):
        for j in c:matrix[i*192+j]=1
    assert ws[73728:110592]==matrix
    assert ws[111000:111192]==b'\x01'*n+bytes(192-n)
    p=struct.pack('<'+'Q'*n,*info['order']);assert ws[111200:112736]==p+bytes(1536-len(p))
    for a,b in [(37120,40960),(110592,111000),(111192,111200),(112736,131072)]:assert ws[a:b]==bytes(b-a)
    info['workspace_matrix_and_unused_gaps_exact']=True
    return info
observations=[];protected=[];libs={};gates={};gate_receipts={}
full=list(range(92));rev=full[::-1];shuffle=full.copy();random.Random(442192).shuffle(shuffle)
assert sum(len(m) for m in meta)==438 and sum(r['relocations'] for r in roster)==507
assert len(providers)==221 and sum(z['imports'] for z in roster)==217
with tempfile.TemporaryDirectory() as tmp:
    d=P(tmp)
    for key in ('192a','192b','64'):(d/key).mkdir()
    for key,profile in [('192a',profile192),('192b',profile192),('64',profile64)]:
        libs[key],gates[key],gate_receipts[key]=profile.load_gate(d/key,cc)
    assert gate_receipts['192a']==gate_receipts['192b'] and (d/'192a/gate.o').read_bytes()==(d/'192b/gate.o').read_bytes() and (d/'192a/gate.so').read_bytes()==(d/'192b/gate.so').read_bytes()
    def observe(name,ids,key='192a',want=0,overrides=None):
        raws=[(overrides or {}).get(i,objects[i]) for i in ids];payload=bundle(raws);w,s=(576,65536) if key=='64' else (1600,131072)
        assert len(ids)<=192
        status,out,ws,memory=gate_call_guarded(gates[key],payload,output_size=w,scratch_size=s)
        assert status==want,(name,key,status,want)
        result={'name':name,'profile':key,'object_ordinals':ids,'status':status,'expected':want,'payload':ident(payload),'output':ident(out),'workspace':ident(ws),'memory':memory,'output_unchanged':out==b'\xa5'*w,'workspace_initial_unchanged':ws==b'\x5a'*s}
        if want:
            assert result['output_unchanged']
            if want==2:assert result['workspace_initial_unchanged']
        else:result['oracle']=pos_check(raws,out,ws,w) if key=='64' else verify192(raws,out,ws)
        for view,k,data in [('input','payload',payload),('output','output',out),('scratch','workspace',ws)]:
            m=result['memory'][view];b=bytes.fromhex(m.pop('payload_hex'));assert b==data and ident(b)==result[k]
            m['payload_sha256']=sha(b)
        observations.append(result);return out
    # All actual typed objects submitted as one exact graph. No capacity padding.
    for tag,ids in [('forward',full),('reverse',rev),('shuffled',shuffle)]:
        assert observe('all92-'+tag,ids)==observe('all92-'+tag+'-cold-repeat',ids,'192b')
        observe('all92-old64-capacity-'+tag,ids,'64',2)
    # Existing 64 and 28 actual closed subsets see exact previous output prefix.
    for label,ids in [('historical64',big),('historical28',other)]:
        for tag,order in [('forward',ids),('reverse',ids[::-1])]:
            a=observe(label+'-'+tag,order);b=observe(label+'-'+tag+'-old64',order,'64')
            assert a[:576]==b and a[576:]==bytes(1024)
    # Exact same 92-object graph only, except deliberate missing/duplicate or
    # single non-executed ABI metadata field. Machine text unchanged.
    observe('all92-missing-provider',[i for i in full if i!=74],want=10)
    observe('all92-duplicate-provider',full+[74],want=9)
    wrong_type,ti=mutate_import(objects[12],'arg0',3)
    wrong_eff,ei=mutate_import(objects[12],'effect',8)
    observe('all92-wrong-type',full,want=8,overrides={12:wrong_type})
    observe('all92-wrong-effect',full,want=8,overrides={12:wrong_eff})
    observe('all92-post-controls',full)
    mask=(1<<64)-1
    for k in ('192a','192b'):
        def no_touch(tag,want,ins,outs=1600,ws=131072,header=None):
            r=no_touch_child(gates[k],input_size=ins,output_size=outs,workspace_size=ws,header=header);assert r['actual']==want
            protected.append({'name':tag,'profile':k,**r})
        for n in (0,576,1599,1601,mask):no_touch('output-shape-'+str(n),1,mask,n)
        for n in (0,65536,131071,131073,mask):no_touch('workspace-shape-'+str(n),1,mask,1600,n)
        for n in (0,15,31,16777217,mask):no_touch('input-length-'+str(n),2,n)
        for tag,h in [('bad-magic',bytes(32)),('count-zero',b'HIALVS01'+bytes(24)),('count-193-header-only',b'HIALVS01'+struct.pack('<Q',193)+bytes(16))]:no_touch(tag,2,32,header=h)
    r=no_touch_child(gates['64'],input_size=32,output_size=576,workspace_size=65536,header=b'HIALVS01'+struct.pack('<Q',92)+bytes(16));assert r['actual']==2
    protected.append({'name':'old64-count92-header-only','profile':'64',**r})
preserve();budget();assert profile192.load_lock()==lock192
assert all(sha(b)==r['object_sha256'] for b,r in zip(objects,rows))
result={'scope':'One actual 92-object graph of previously qualified ordinary anonymous numerical metadata, no candidate math object executed or linked; no 274 graph, no unrelated object or actual kernel, no production change. Prior small real 64/28 components and 16/24/32/64 gates remain exact. Deliberate duplicate/missing/ABI controls use only these ordinary objects; count193 tests a header, not a 193-object input. All prior compiler/stack semantics remain separate.',
'gate_remote_commit':'5a02f6e29d3b6f334760462111fe8ca3a13ac410','gate_source_helper_blob_pins':pins,'new_gate_prior_neutral_receipt_blob':'f3fff8b850b8e0dbac41c933da701e93e72be903','prior_real64_receipt_index_blob':'28372d2554c0d58976472be2bc92e987bbc1a2b8','exact_v23_source_lock_blob':blob(lockraw),'real_shape_receipt_blob':blob(shape),'reused_pinned_prior_run_blob':blob(raw),'no_touch_exact_function_sha256':sha(nt_source.encode()),'gate_receipts':gate_receipts,'new_gate_cold_objects_and_ELFs_identical':True,'all92_original_objects_two_colds_byte_identical':True,'components':components,'roster':roster,'negative_modified_metadata':[ti,ei],'observations':observations,'positive_profiles':sum(x['status']==0 for x in observations),'negative_profiles':sum(x['status']!=0 for x in observations),'protected_no_touch':protected,'protected_no_touch_count':len(protected),'old_profile_source_locks_unchanged':True}
print(json.dumps(result,sort_keys=True,indent=2))
