import pathlib,json,re,hashlib,sys
ROOT=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace/source-r2')
OUT=pathlib.Path('/tmp/heptakernel-c5db-native-third')
COMMAND=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace/r2-third-preservation')
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import default_task_domain_vm_transition_build_support as native
r=json.loads((OUT/'report.json').read_bytes());library=pathlib.Path(r['graph']['linked']['path']);raw=library.read_bytes()
assert hashlib.sha256(raw).hexdigest()==r['graph']['linked']['shared_sha256']
e=native.elf(raw);section=e['sections']['.text'];symbols={k:v['value'] for k,v in e['symbols'].items()}
ins=native.stack.decode(section['data'],section['address'],pathlib.Path(r['stack']['decoder']['path']))
exports={name:row['address'] for binding in r['native_text_binding']['objects'].values() for name,row in binding['exports'].items()}
all_call_targets={native.stack.direct_target(i) for i in ins.values() if i.operation=='call'}
rows=[];lookup={}
for role,b in r['native_text_binding']['objects'].items():
 source=pathlib.Path(r[role]['path']).with_suffix('.hepta').read_bytes()
 assert hashlib.sha256(source).hexdigest()==r[role]['source_sha256']
 matches=list(re.finditer(rb'(?m)^fn (\w+)\(',source));bodies={m[1].decode():source[m.start():matches[i+1].start() if i+1<len(matches) else len(source)] for i,m in enumerate(matches)}
 lo=b['text_base'];hi=lo+b['text_bytes'];export_addresses={x['address'] for x in b['exports'].values()}
 starts=[a for a,i in ins.items() if lo<=a<hi and i.raw==b'\x55' and i.operation=='push' and i.operands=='rbp' and ins.get(i.following) and ins[i.following].raw==b'\x48\x89\xe5']
 private=[a for a in starts if a not in export_addresses]
 assert len(private)==len(bodies),(role,len(private),len(bodies))
 local=dict(zip(bodies,private,strict=True))
 for name,address in local.items():
  if role=='caller':assert address in all_call_targets,(role,name,address)
  stop=min((x for x in starts if x>address),default=hi)
  actual=[native.stack.direct_target(i) for a,i in ins.items() if address<=a<stop and i.operation=='call']
  names=[x.decode() for x in re.findall(rb'\{"function":"(\w+)"\}',bodies[name])]
  expected=[local[x] if x in local else exports[x] for x in names]
  assert actual==expected,(role,name,actual,expected)
  pos=address+4;reserved=0
  while pos in ins:
   i=ins[pos]
   if i.raw[:3]==b'\x48\x81\xec' and len(i.raw)==7:
    reserved+=int.from_bytes(i.raw[3:],'little');pos=i.following
    if pos in ins and ins[pos].raw==b'\x48\x8b\x04\x24':pos=ins[pos].following
   else:break
  row={'role':role,'name':name,'kind':'hia_internal','is_actual_direct_call_target':address in all_call_targets,'address':address,'object_offset':address-lo,'initial_reserved_stack_bytes':reserved,'source_bytes':len(bodies[name]),'source_sha256':hashlib.sha256(bodies[name]).hexdigest(),'called_functions':names,'called_addresses':actual,'complete_call_order_matches':True}
  rows.append(row);lookup[address]=row
 for name,item in b['exports'].items():
  address=item['address'];stop=address+item['bytes']
  actual=[native.stack.direct_target(i) for a,i in ins.items() if address<=a<stop and i.operation=='call']
  assert actual==[local[name]],(role,name,actual)
  pos=address+4;i=ins[pos];assert i.raw[:3]==b'\x48\x81\xec'
  row={'role':role,'name':name,'kind':'export_wrapper','address':address,'initial_reserved_stack_bytes':int.from_bytes(i.raw[3:],'little'),'called_functions':[name],'called_addresses':actual,'complete_call_order_matches':True}
  rows.append(row);lookup[address]=row
analyzer=native.stack.Analyzer(ins,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
critical={}
for name in native.CALLER_EXPORTS:
 b=analyzer.function(symbols[name]);original=r['stack']['exports'][name]
 assert b['bytes']==original['export_stack_bytes'] and b['chain']==original['critical_chain']
 critical[name]=[{**lookup[a],'complete_transitive_bytes':analyzer.functions[(a,'native')]['bytes'],'analyzer_function':analyzer.functions[(a,'native')]} for a in b['chain']]
value={'schema':'heptakernel.vm-stack-c5db-source-native-map.v1','source_commit':'c5dbcc5575e814807cdb9715975d95c014b3a900','library':r['stack']['library'],'decoder':r['stack']['decoder'],'whole_linked_text_decoded':True,'all_hia_functions_complete_direct_call_order_checked':True,'mapped_functions':rows,'critical_chains':critical,'original_all15_bounds':r['stack']['exports'],'additional_subject_entries':0,'additional_native_compiler_executions':0}
assert sum(x['kind']=='hia_internal' for x in rows)==221
assert sum(x['role']=='caller' and x['kind']=='hia_internal' for x in rows)==71
p=COMMAND/'source-native-function-map.json';assert not p.exists();p.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
print(json.dumps({'source_function_count':sum(x['kind']=='hia_internal' for x in rows),'caller_functions':sum(x['role']=='caller' and x['kind']=='hia_internal' for x in rows),'critical':{k:[{f:x[f] for f in ('role','name','kind','address','initial_reserved_stack_bytes','complete_transitive_bytes')} for x in v] for k,v in critical.items()}},sort_keys=True),flush=True)
