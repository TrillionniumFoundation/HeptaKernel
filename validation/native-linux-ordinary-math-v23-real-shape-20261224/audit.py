#!/usr/bin/env python3
"""Inspect exact prior ordinary v23 source and ELF; no recompilation or execution."""
import collections,contextlib,hashlib,io,json,pathlib,re,subprocess,sys
P=pathlib.Path
here=P(__file__).resolve().parent;root=here.parent.parent
cold=root/'validation/native-linux-ordinary-math-v23-cold-20261224'
pack,selected=map(P,sys.argv[1:3])
ext=selected/'external/pr434/src/linux_bit_scan_v1.hepta'
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a):return subprocess.check_output([str(x) for x in a],text=True)
def readp(p,h):b=p.read_bytes();assert blob(b)==h,(p,h);return json.loads(b)
lock=readp(cold/'source-lock.json','952fe3b41e474d7c61f62cdc743bd88a80e51f42')
assert len(lock['source_objects'])==92
def tys(s,decl=False):
    if not s:return []
    out=[a.split(':')[1] if decl else a for a in s.split(',')]
    assert set(out)<=set('u8 u16 u32 u64 i8 i16 i32 i64 bool usize readbuf mutbuf'.split()),out
    return out
def slots(ts):return sum(2 if t in ('readbuf','mutbuf') else 1 for t in ts)
def parse(raw):
    out=[];imports={};exports=[];f=None;b=None
    for l in raw.decode().splitlines():
        l=l.strip()
        if not l or l.startswith('hia-asm.v1 '):continue
        if l.startswith('exports('):
            assert not exports;exports=l[len('exports('):-1].split(',');continue
        if l.startswith('import '):
            m=re.fullmatch(r'import (\w+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\)',l);assert m,l
            n,a,z,e=m.groups();assert n not in imports
            imports[n]={'args':tys(a),'result':tys(z),'effects':e,'physical_argument_slots':slots(tys(a))};continue
        if l.startswith('fn '):
            assert f is None
            m=re.fullmatch(r'fn (\w+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\((\w+)\)',l);assert m,l
            n,a,z,e,entry=m.groups();f={'name':n,'arguments':tys(a,True),'result':tys(z),'effects':e,'entry':entry,'blocks':0,'instructions':0,'terminators':0,'block_arg_counts':[],'call_targets':[],'max_instructions_per_block':0,'typed_instruction_results':0};continue
        if l.startswith('block '):
            m=re.fullmatch(r'block (\w+)\(([^)]*)\)',l);assert m,l
            assert f is not None and (b is None or b['term'])
            n,a=m.groups();bt=tys(a,True);f['blocks']+=1;f['block_arg_counts'].append(len(bt))
            b={'term':False,'ins':0}
            if f['blocks']==1:assert n==f['entry'] and bt==f['arguments']
            continue
        if l=='end':
            assert f is not None and b['term'] and f['blocks']==f['terminators']
            f['block_args_total']=sum(f['block_arg_counts']);f['block_args_max']=max(f.pop('block_arg_counts'));f.pop('entry')
            f['logical_argument_count']=len(f['arguments']);f['source_call_count']=len(f['call_targets'])
            out.append(f);f=None;b=None;continue
        assert f is not None and b is not None and not b['term'],l
        if l.startswith(('ret(','branch ','jump ')):
            f['terminators']+=1;b['term']=True
            f['max_instructions_per_block']=max(f['max_instructions_per_block'],b['ins']);continue
        m=re.fullmatch(r'(_|\w+:\w+) = (\w+(?:\.\w+)*)\(([^)]*)\)(?: (\{.*\}))?',l);assert m,l
        lhs,op,args,meta=m.groups();f['instructions']+=1;b['ins']+=1
        f['typed_instruction_results']+=lhs!='_'
        if op=='call':f['call_targets'].append(json.loads(meta)['function'])
    assert f is None and len(out)==len({q['name'] for q in out}) and set(exports)<={q['name'] for q in out}
    for q in out:
        q['exported']=q['name'] in exports
        if q['exported']:q['external_physical_argument_slots']=slots(q['arguments'])
    return out,imports,exports
# Capture the exact earlier approved decoder without modifying its checks.
# Its JSON output must match the pinned historic machine evidence.
def graph(order):
    p=cold/'analyze.py';raw=p.read_bytes();assert blob(raw)=='30368651648cb6141f25ff5e536354c8bb31ada8'
    s=raw.decode();old="exec(compile(s,str(original),'exec'),{'pack':pack,'repo':repo,'selected':selected,'ext':ext,'lock':lock})"
    assert s.count(old)==1
    s=s.replace(old,"captured={'pack':pack,'repo':repo,'selected':selected,'ext':ext,'lock':lock};exec(compile(s,str(original),'exec'),captured)")
    old_argv=sys.argv;sys.argv=[str(p),str(pack),str(selected),str(ext),order];out=io.StringIO();g={'__file__':str(p),'__name__':'__main__'}
    try:
        with contextlib.redirect_stdout(out):exec(compile(s,str(p),'exec'),g)
    finally:sys.argv=old_argv
    receipt_blob={'forward':'52bf5db996fec521d24c3349419047d6039f1405','reverse':'95929b045f5f9064a8b3d3702ce1d3f9cc4bc612'}[order]
    assert json.loads(out.getvalue())==readp(cold/('static-'+order+'.json'),receipt_blob)
    z=g['captured'];return z
graphs={d:graph(d) for d in ('forward','reverse')}
rows=[];mapping={d:{} for d in graphs};all_export={}
for i,r in enumerate(lock['source_objects']):
    raw=(selected/r['source']).read_bytes();assert sha(raw)==r['source_sha256'] and blob(raw)==r['source_blob']
    obj=pack/'objects'/f'{i:02}.o';assert sha(obj.read_bytes())==r['object_sha256']
    fs,im,ex=parse(raw);assert set(ex)==set(r['exports']) and set(im)==set(r['actual_plt32'])
    syms={n:int(a,16) for a,t,n in (l.split() for l in run('nm','-n',obj).splitlines() if len(l.split())==3) if t=='T'}
    assert set(syms)==set(ex)
    starts=[int(z,16) for z in re.findall(r'^\s*([0-9a-f]+):\t55\s*\tpush\s+%rbp\s*$',run('objdump','-d','-w',obj),re.M)]
    assert len(starts)==len(fs)+len(ex) and set(starts[len(fs):])==set(syms.values()) and not set(starts[:len(fs)])&set(syms.values())
    # Source declaration order hypothesis verified jointly by export-wrapper
    # targets and every source call target, including multiplicities/order.
    names=[q['name'] for q in fs]+[n for n,v in sorted(syms.items(),key=lambda x:x[1])]
    for d,g in graphs.items():
        linked={n:a for a,n in g['names'].items()};bases={linked[n]-syms[n] for n in ex};assert len(bases)==1
        base=bases.pop();ords=[g['byaddr'][base+x] for x in starts];assert ords==list(range(ords[0],ords[0]+len(ords)))
        for j,(n,o) in enumerate(zip(names,ords)):
            assert o not in mapping[d]
            mapping[d][o]=(i,n,j>=len(fs))
        for j,q in enumerate(fs):
            f=g['frames'][ords[j]];b,dep,path=g['bound'](ords[j])
            q[d]={'frame_ordinal':ords[j],'object_offset':starts[j],'frame_allocation_bytes':f['frame_bytes'],'raw_call_stack_bytes':b,'max_depth_frames':g['depth'](ords[j],[]),'max_byte_path_depth':dep,'original_formula_bytes':3*(b+8)+4096}
        for n in ex:
            o=g['byaddr'][linked[n]];j=names.index(n);assert g['frames'][o]['calls']==[ords[j]]
            all_export.setdefault(n,{})[d]=g['exports'][n]
    assert all(q['forward']['frame_allocation_bytes']==q['reverse']['frame_allocation_bytes'] and q['forward']['raw_call_stack_bytes']==q['reverse']['raw_call_stack_bytes'] and q['forward']['max_depth_frames']==q['reverse']['max_depth_frames'] for q in fs)
    rows.append({'ordinal':i,'source':r['source'],'source_blob':r['source_blob'],'object_sha256':r['object_sha256'],'functions':fs,'imports':im,'exports':ex,'blocks':sum(f['blocks'] for f in fs),'instructions':sum(f['instructions'] for f in fs),'terminators':sum(f['terminators'] for f in fs),'max_function_blocks':max(f['blocks'] for f in fs),'max_function_instructions':max(f['instructions'] for f in fs),'function_count':len(fs),'max_raw_call_stack_bytes':max(f['forward']['raw_call_stack_bytes'] for f in fs)})
for d,g in graphs.items():
    assert len(mapping[d])==len(g['frames'])
    for row in rows:
        i=row['ordinal']
        for f in row['functions']:
            o=f[d]['frame_ordinal'];expected=[]
            for n in f['call_targets']:
                if n in row['imports']:
                    expected.append(next(x for x,v in mapping[d].items() if v[1:]==(n,True)))
                else:expected.append(next(x for x,v in mapping[d].items() if v==(i,n,False)))
            assert g['frames'][o]['calls']==expected,(d,row['source'],f['name'],expected,g['frames'][o]['calls'])
# Recheck catalog typed external signatures and exact consumer evidence.
catalog_raw=(pack/'catalog.json').read_bytes();assert sha(catalog_raw)==lock['catalog_sha256'];catalog=json.loads(catalog_raw)
assert len(catalog['exports'])==221 and len(catalog['typed_edges'])==217
for r in rows:
    for f in r['functions']:
        if f['exported']:
            c=catalog['exports'][f['name']];assert c['hia_arguments']==f['arguments'] and [c['hia_result']]==f['result'] and c['object_sha256']==r['object_sha256']
            assert all_export[f['name']]['forward']['conservative_call_stack_bytes']==all_export[f['name']]['reverse']['conservative_call_stack_bytes']
            f['external_wrapper']={d:{'raw_call_stack_bytes':all_export[f['name']][d]['conservative_call_stack_bytes'],'max_depth_frames':all_export[f['name']][d]['max_depth_frames'],'original_formula_bytes':3*(all_export[f['name']][d]['conservative_call_stack_bytes']+8)+4096} for d in graphs}
abi={d:readp(cold/('c-abi-'+d+'.json'),h) for d,h in [('forward','fa3c4ee7844fa0ef64c1c9b500588747c87b18e1'),('reverse','2fde94925389252c465eb6ae6760ca458d11285b')]}
assert all(a['actual_export_imports_per_C_profile']==221 and a['total_native_calls_per_positive_profile']==291 for a in abi.values())
frontier={}
for stem,h,fields in [('abi-envelope','c931b8ef1ad549c6b8d21454803a1c2870747ae5',['scalar_return_arity','over_6_accepted_compilations','under_or_equal_6_failures']),('payload-refinement','639bed044973f96224d88c7ffee52f31b6c480c4',['empirical_single_function_brackets']),('stack-frontier','54aa8c3f91408706089e395340a037fba75ce419',['empirical_strict_brackets']),('hierarchical-payload','888926bb2740aec60ab87eef3503b47b08587786',['summary'])]:
    path=f'validation/hia-disjoint-ordinary-{stem}-v1-20261224/receipt.json';b=subprocess.check_output(['git','-C',str(root),'show','a0745ed1a834eb99d238114b7f2a0b13d2ef08e2:'+path]);assert blob(b)==h
    q=json.loads(b);assert q['compiler_sha256']==lock['compiler_sha256'];frontier[stem]={'blob':h,'scope':q['scope'],**{k:q[k] for k in fields}}
def tops(key,kind='functions'):
    ls=[(r['ordinal'],f['name'],f[key]) for r in rows for f in r['functions']] if kind=='functions' else [(r['ordinal'],r['source'],r[key]) for r in rows]
    return sorted(ls,key=lambda x:(-x[2],x[0],x[1]))[:5]
def dist(values):return dict(sorted(collections.Counter(values).items()))
funs=[f for r in rows for f in r['functions']]
summary={'scope':'Exact historical ordinary v23 source/object/linked ELF static audit only; no new native execution, no actual kernel or general compiler guarantee. Private names matched by source emission order plus all real direct call edges, not debug symbols. Internal block args are logical counts, not external SysV ABI slots. Synthetic shape frontiers are observed examples, not proof of universal acceptance or general stack bounds.',
'compiler_sha256':lock['compiler_sha256'],'source_lock_blob':'952fe3b41e474d7c61f62cdc743bd88a80e51f42','objects':len(rows),'functions':len(funs),'exports':len(all_export),'typed_edges':len(catalog['typed_edges']),'total_blocks':sum(r['blocks'] for r in rows),'total_nonterminator_instructions':sum(r['instructions'] for r in rows),'total_terminators':sum(r['terminators'] for r in rows),'actual_machine_frames_per_order':len(mapping['forward']),'actual_direct_calls_per_order':sum(len(g['calls']) for g in graphs['forward']['frames']),'source_calls_verified_each_order':sum(f['source_call_count'] for f in funs),'wrapper_calls_verified_each_order':len(all_export),
'object_top_functions':tops('function_count','objects'),'object_top_blocks':tops('blocks','objects'),'object_top_instructions':tops('instructions','objects'),'function_top_blocks':tops('blocks'),'function_top_instructions':tops('instructions'),
'export_physical_slots_distribution':dist(f['external_physical_argument_slots'] for f in funs if f['exported']),'import_physical_slots_distribution':dist(x['physical_argument_slots'] for r in rows for x in r['imports'].values()),'internal_block_logical_max':max(f['block_args_max'] for f in funs),'internal_function_logical_argument_max':max(f['logical_argument_count'] for f in funs),'external_return_arity_distribution':dist(len(f['result']) for f in funs if f['exported']),
'raw_function_max':max(f['forward']['raw_call_stack_bytes'] for f in funs),'raw_wrapper_max':max(v['forward']['conservative_call_stack_bytes'] for v in all_export.values()),'wrapper_max_depth':max(v['forward']['max_depth_frames'] for v in all_export.values()),'original_gate_max':max(3*(v['forward']['conservative_call_stack_bytes']+8)+4096 for v in all_export.values()),'original_gate_hold':sum(3*(v['forward']['conservative_call_stack_bytes']+8)+4096>16384 for v in all_export.values()),'wrapper_worst':sorted([(n,v['forward']['conservative_call_stack_bytes'],v['forward']['max_depth_frames']) for n,v in all_export.items()],key=lambda x:(-x[1],x[0]))[:10],
'frontier_receipts':frontier,'existing_C_semantic_consumer_receipts':{'forward':'fa3c4ee7844fa0ef64c1c9b500588747c87b18e1','reverse':'2fde94925389252c465eb6ae6760ca458d11285b','existing_actual_calls':1746,'existing_wrong_expected_controls':2},
'limits_observed_shapes':{'function_blocks':256,'function_instructions':2048,'object_functions':128,'object_blocks':1536,'object_instructions':8192,'external_physical_slots':6},'near_observed_shape_limits':{'object_function_count':{'actual_max':max(r['function_count'] for r in rows),'frontier':128},'object_blocks':{'actual_max':max(r['blocks'] for r in rows),'frontier':1536},'object_instructions':{'actual_max':max(r['instructions'] for r in rows),'frontier':8192},'function_blocks':{'actual_max':max(f['blocks'] for f in funs),'frontier':256},'function_instructions':{'actual_max':max(f['instructions'] for f in funs),'frontier':2048}},'export_max_slot_names':[f['name'] for f in funs if f.get('external_physical_argument_slots')==6],'import_max_slot_sites':[(r['ordinal'],n) for r in rows for n,x in r['imports'].items() if x['physical_argument_slots']==6],'limits_conclusion':'Source metrics do not transfer synthetic frame or instruction distribution; compiler shape capacities and original conservative stack acceptance are independent. No source object newly compiled or no synthetic workload substituted for original semantic evidence.'}
for q in summary['near_observed_shape_limits'].values():
    q['headroom_count']=q['frontier']-q['actual_max'];q['observed_shape_utilization_pct']=round(100*q['actual_max']/q['frontier'],3)
assert summary['original_gate_hold']==0 and summary['original_gate_max']==16360
assert all(q['headroom_count']>0 for q in summary['near_observed_shape_limits'].values())
out=P(sys.argv[3]);out.mkdir(exist_ok=True);shards=[]
for k in range(0,len(rows),8):
    path=out/f'rows-{k:02}.json';data=json.dumps(rows[k:k+8],sort_keys=True,separators=(',',':')).encode()+b'\n';path.write_bytes(data);shards.append({'path':path.name,'sha256':sha(data),'blob':blob(data),'objects':len(rows[k:k+8])})
summary['row_shards']=shards
(out/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in summary.items() if k not in ('frontier_receipts','row_shards')},indent=2))
