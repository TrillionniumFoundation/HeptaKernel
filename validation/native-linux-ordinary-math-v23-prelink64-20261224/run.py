#!/usr/bin/env python3
"""Only metadata of qualified anonymous ordinary numerical objects; never execute those objects."""
import hashlib,json,pathlib,random,struct,sys,tempfile,shutil,collections
P=pathlib.Path
root=P(__file__).resolve().parents[2]
gate_repo,pack,pack2,cc=map(lambda p:P(p).resolve(),sys.argv[1:5])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b)}
def budget():
    d=shutil.disk_usage(root);assert d.free>=5.3*1024**3
    import os
    assert os.statvfs(root).f_favail>=70000
budget()
pins={
'compatibility/hia-view-prelink64-ordinary-lock.json':'a1652afd8f7409e860850fb6e049c83f44b52945',
'src/hia_view_prelink64.hepta':'ea6f2af172b06c40c8106d72f9fbd6dbc4f4077b',
'tests/hia_link_scalar_support.py':'def4050e08d9a2b64489d4c39e3739a8f0f7853e',
'tests/hia_link_views_support.py':'877500b099b2c8a9e790ec6854316e0b62f18829',
'tools/author_hia_view_prelink64.py':'dd1ca0438ff42a6d65790ef46a670e8600420ded',
'tools/hia_view_prelink64.py':'7a368238cda5090a31a32ef9cb4608eefb0b27ea',
'compatibility/hia-link-views-toolchain-lock.json':'7e6827c207e0cb5755d9f49c5389c14a1163dc3e',
'compatibility/hia-toolchain-lock.json':'80031138e797f9dce282ca7e876012639cc6dbd7',
'compatibility/hia-view-prelink24-lock.json':'ba640e68787471ce49d0c5a14f255751406260e3',
'compatibility/hia-view-prelink32-lock.json':'fddb15d8354c034338ead2193573bc0a968aa8c4',
'src/hia_view_prelink.hepta':'62bd5e8820c744ee08b3aa509603200948e15cac',
'src/hia_view_prelink24.hepta':'1ad182d03e3d8433602a78024cf86f449e985597',
'src/hia_view_prelink32.hepta':'a6f66404a7759366d20beedfc272b1209714459a',
'tools/author_hia_scalar_prelink.py':'d8e1fcbfdccfb8a7954929f2d33e5650d356d7a5',
'tools/author_hia_view_prelink.py':'e714293148e8946202a9a81530a315209ea3d0a5',
'tools/author_hia_view_prelink24.py':'1783613501c0ad0908ada2b015723725c54e66c7',
'tools/author_hia_view_prelink32.py':'ec5b55e3085b6eee6b776d5f4993c1326903928c',
'tools/hia_view_prelink24.py':'1ab030d062b645f76d01fe9f19afc060ecf427aa',
'tools/hia_view_prelink32.py':'0e52c1e41bbb731fac9679b285a905df58db9340',
'tools/hia_link_scalar_overlay.py':'6fff5b8c428dc19e03d46b1f9bcfbc885e651275',
'tests/test_hia_link_scalar.py':'95c9d743f4c16d17d69e1fa1c8be9b51678dbbf8',
'tools/bootstrap_hia_link_scalar.py':'40af5215a9a96202fe37c9ed48997266e6a50e5e',
'tools/bootstrap_hia_kernel.py':'bbf52e4621e97ecddbe90973a6573999f5a9b572'}
def preserve():assert all(blob((gate_repo/p).read_bytes())==h for p,h in pins.items())
preserve()
assert sha(cc.read_bytes())=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
sys.path[:0]=[str(gate_repo/'tests'),str(gate_repo/'tools')]
import hia_view_prelink64 as profile64,hia_view_prelink32 as profile32,hia_view_prelink24 as profile24
from hia_link_scalar_support import elf,load_gate
from hia_link_views_support import bundle,gate_call_guarded
cold=root/'validation/native-linux-ordinary-math-v23-cold-20261224'
lockraw=(cold/'source-lock.json').read_bytes();assert blob(lockraw)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42'
lock=json.loads(lockraw);rows=lock['source_objects'];assert len(rows)==92
shape=(root/'validation/native-linux-ordinary-math-v23-real-shape-20261224/summary.json').read_bytes();assert blob(shape)=='be0ae4ea69cb4a8ccaee5d323923d13c46bd1852'
assert json.loads(shape)['original_gate_hold']==0
def u64(b,off):return struct.unpack_from('<Q',b,off)[0]
def records(b):
    e=elf(b);s=e['sections']['.hia.abi'];h=s['data'];assert h[:8]==b'HIALVW01' and u64(h,8)==1 and u64(h,24)==320 and len(h)==32+u64(h,16)*320
    result=[]
    for i in range(u64(h,16)):
        at=32+i*320;k,n,a,r,eff=struct.unpack_from('<5Q',h,at)
        name=h[at+168:at+168+n].decode();args=struct.unpack_from('<'+'Q'*a,h,at+40)
        assert k in (1,2)
        result.append((k,name,(args,r,eff),s['offset']+at))
    rel=e['sections'].get('.rela.text',{}).get('size',0)//24
    return result,rel
objects=[];meta=[];roster=[]
for i,r in enumerate(rows):
    b=(pack/'objects'/f'{i:02}.o').read_bytes();b2=(pack2/'objects'/f'{i:02}.o').read_bytes()
    assert b==b2 and sha(b)==r['object_sha256']
    rec,rel=records(b)
    assert {n for k,n,_,_ in rec if k==2}==set(r['exports'])
    assert {n for k,n,_,_ in rec if k==1}==set(r['actual_plt32'])
    assert rel==sum(r['actual_plt32'].values())
    objects.append(b);meta.append(rec)
    roster.append({'ordinal':i,'source':r['source'],'object_sha256':sha(b),'bytes':len(b),'imports':sum(k==1 for k,*_ in rec),'exports':sum(k==2 for k,*_ in rec),'relocations':rel})
providers={n:i for i,m in enumerate(meta) for k,n,*_ in m if k==2}
assert len(providers)==221
deps=[{providers[n] for k,n,*_ in m if k==1} for m in meta]
components=[];seen=set()
for i in range(92):
    if i in seen:continue
    c={i}
    while True:
        n=c|{j for j,s in enumerate(deps) if s&c}|set().union(*(deps[j] for j in c))
        if n==c:break
        c=n
    components.append(sorted(c));seen|=c
assert sorted(map(len,components))==[1]*14+[2,3,4,5,64]
big=next(c for c in components if len(c)==64);small=[c for c in components if 1<len(c)<64];small_union=sorted(sum(small,[]));other=sorted(set(range(92))-set(big));assert len(small_union)==14 and len(other)==28
def oracle(raws):
    exports={};imports=[];rr=rel=0
    for i,b in enumerate(raws):
        rec,r=records(b);rr+=len(rec);rel+=r
        for k,n,s,_ in rec:
            if k==2:assert n not in exports;exports[n]=(i,s)
            else:imports.append((i,n,s))
    graph=[set() for _ in raws]
    for i,n,s in imports:
        j,t=exports[n];assert s==t
        graph[i].add(j)
    done=set();order=[]
    while len(done)<len(raws):
        before=len(done)
        for i,c in enumerate(graph):
            if i not in done and c<=done:done.add(i);order.append(i)
        assert len(done)>before
    return {'objects':len(raws),'records':rr,'relocations':rel,'imports':len(imports),'exports':len(exports),'unique_edges':sum(map(len,graph)),'order':order},graph
def pos_check(raws,out,ws,w):
    info,graph=oracle(raws);n=len(raws)
    expected=b'HIALVO01'+struct.pack('<QQQ',n,info['records'],info['relocations'])+struct.pack('<'+'Q'*n,*info['order'])
    assert out==expected+bytes(w-len(expected))
    if w==576:
        matrix=bytearray(4096)
        for i,c in enumerate(graph):
            for j in c:matrix[i*64+j]=1
        assert ws[49152:53248]==matrix
        assert ws[53300:53364]==b'\x01'*n+bytes(64-n)
        order=struct.pack('<'+'Q'*n,*info['order'])
        assert ws[53400:53912]==order+bytes(512-len(order))
        for begin,end in [(12544,16384),(53248,53300),(53364,53400),(53912,65536)]:assert ws[begin:end]==bytes(end-begin)
        info['workspace_matrix_and_unused_gaps_exact']=True
    return info
def mutate_import(raw,field,new):
    rec,_=records(raw);k,n,(args,r,eff),at=next(z for z in rec if z[0]==1)
    b=bytearray(raw);off=at+(40 if field=='arg0' else 32);old=u64(raw,off);assert old!=new;struct.pack_into('<Q',b,off,new)
    b=bytes(b);assert b[:off]==raw[:off] and b[off+8:]==raw[off+8:] and elf(b)['sections']['.text']['data']==elf(raw)['sections']['.text']['data']
    return b,{'import':n,'field':field,'original':old,'changed':new,'relative_object_offset':off,'original_object':sha(raw),'changed_metadata_object':sha(b),'machine_text_unchanged':True}
observations=[];libraries={};gates={};gate_receipts={}
with tempfile.TemporaryDirectory() as td:
    d=P(td)
    for key in ('64a','64b','32','24','16'):(d/key).mkdir()
    for key,mod in [('64a',profile64),('64b',profile64),('32',profile32),('24',profile24)]:
        libraries[key],gates[key],gate_receipts[key]=mod.load_gate(d/key,cc)
    libraries['16'],gates['16'],gate_receipts['16']=load_gate(d/'16',gate_repo/'src/hia_view_prelink.hepta',cc)
    assert gate_receipts['64a']==gate_receipts['64b'] and (d/'64a/gate.o').read_bytes()==(d/'64b/gate.o').read_bytes() and (d/'64a/gate.so').read_bytes()==(d/'64b/gate.so').read_bytes()
    def observe(name,ids,key='64a',want=0,overrides=None):
        raws=[(overrides or {}).get(i,objects[i]) for i in ids];payload=bundle(raws);w=576 if key.startswith('64') else (320 if key=='32' else 256)
        status,out,ws,memory=gate_call_guarded(gates[key],payload,output_size=w,scratch_size=65536)
        assert status==want,(name,key,status,want)
        info={'name':name,'profile':key,'object_ordinals':ids,'status':status,'expected':want,'payload':ident(payload),'output':ident(out),'workspace':ident(ws),'memory':memory,'output_unchanged':out==b'\xa5'*w,'workspace_initial_unchanged':ws==b'\x5a'*65536}
        if want:
            assert info['output_unchanged']
            if want==2:assert info['workspace_initial_unchanged']
        else:info['oracle']=pos_check(raws,out,ws,w)
        for view,k,data in [('input','payload',payload),('output','output',out),('scratch','workspace',ws)]:
            m=info['memory'][view];b=bytes.fromhex(m.pop('payload_hex'));assert b==data and ident(b)==info[k]
            m['payload_sha256']=sha(b)
        observations.append(info);return out
    for c in small:
        for rev in (False,True):
            ids=list(reversed(c)) if rev else c
            tag='small-'+str(len(c))+('-reverse' if rev else '-forward')
            new=observe(tag,ids)
            for k in ('16','24','32'):
                old=observe(tag+'-old-'+k,ids,k);assert new[:len(old)]==old and new[len(old):]==bytes(len(new)-len(old))
    for label,ids in [('small-union14',small_union),('other28',other)]:
        new=observe(label,ids);observe(label+'-reverse',list(reversed(ids)))
        for k,n in [('16',16),('24',24),('32',32)]:
            if len(ids)<=n:
                old=observe(label+'-old-'+k,ids,k);assert new[:len(old)]==old and new[len(old):]==bytes(len(new)-len(old))
            else:observe(label+'-old-capacity-'+k,ids,k,2)
    shuffled=big.copy();random.Random(44223).shuffle(shuffled)
    for tag,ids in [('forward',big),('reverse',list(reversed(big))),('shuffled',shuffled)]:
        observe('largest64-'+tag,ids);observe('largest64-'+tag+'-cold-repeat',ids,'64b')
    for k in ('16','24','32'):observe('largest64-old-capacity-'+k,big,k,2)
    # Late real consumer/known provider small graph controls. Objects themselves are not executed.
    c=[12,74,75];assert c in small and 74 in deps[12] and 74 in deps[75]
    observe('missing-provider-small',[12,75],want=10)
    observe('duplicate-provider-small',[12,74,75,74],want=9)
    rec=next(z for z in meta[12] if z[0]==1);assert rec[2][0][0]==1 and rec[2][2]==0
    wrong_type,type_info=mutate_import(objects[12],'arg0',3)
    wrong_effect,effect_info=mutate_import(objects[12],'effect',8)
    observe('wrong-scalar-type-metadata-small',c,want=8,overrides={12:wrong_type})
    observe('wrong-effect-metadata-small',c,want=8,overrides={12:wrong_effect})
    # Largest real component: remove provider with a surviving import; keep object cap <=64.
    victim=next(i for i in big if any(i in deps[j] for j in big if j!=i))
    observe('largest-component-missing-provider',[i for i in big if i!=victim],want=10)
    # Repeat positive exact original bytes after negative controls.
    observe('largest64-post-controls',big)
preserve();budget()
assert all(sha(b)==r['object_sha256'] for b,r in zip(objects,rows))
positive=sum(x['status']==0 for x in observations)
result={'scope':'Actual original v23 ordinary math object metadata, never execute, link or modify those math objects. Gate itself is separately qualified ordinary prelink64, not whole Linux, production linker or kernel ABI. No >64 object input used. Previous independent source-only native semantic/stack evidence remains distinct. Older gates tested on same closed small graphs only and capacity refusal for larger graphs; prior sources/locks remain exact.',
'gate_remote_commit':'ec9d79cf0fbadc69ba5d56b6cac343d51d823175','gate_source_helper_blob_pins':pins,'exact_v23_lock_blob':blob(lockraw),'real_shape_receipt_blob':blob(shape),'gate_receipts':gate_receipts,'new_gate_cold_objects_and_ELFs_identical':True,'all92_original_objects_two_colds_byte_identical':True,'components':components,'roster':roster,'negative_modified_metadata':[type_info,effect_info],'negative_largest_missing_provider_ordinal':victim,'observations':observations,'positive_profiles':positive,'negative_profiles':len(observations)-positive,'old_profile_source_locks_unchanged':True}
print(json.dumps(result,sort_keys=True,indent=2))
