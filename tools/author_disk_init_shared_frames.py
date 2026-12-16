#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive inactive shared-VM frame, initializer and usercopy ABI roles.

This is source authoring and structural checking only. No compiler, generated
object, provider, native library, prelink entry or guest is invoked.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import re

PINS = {
 'src/disk_init_vm_frame.hepta':'824a8ca2161d7bf76bf7c36019674cada39736cd',
 'src/disk_init_usercopy_frame.hepta':'65163288758ac3dd23f0c9714516d0688e9a75c1',
 'src/disk_init_shared_vm_coordinator.hepta':'6b55d9d7baa7cb4a9b60c09351446335a36e4700',
 'src/disk_init_shared_usercopy_plan.hepta':'222d622c3ef2835bf61db59b5cf1ff60f53680eb',
 'src/disk_init_shared_usercopy_transfer.hepta':'b75df0a3be69ccb9280223c124aa1c0f3d905843',
 'compatibility/disk-init-vm-frame-abi.json':'7f2f91e05ca5d057aac616de257df21fa5c71ab9',
 'compatibility/disk-init-usercopy-frame-abi.json':'73ad94f84b2250f1043ba546b6d8dddc31e235c4',
 'compatibility/disk-init-shared-vm-coordinator-abi.json':'00b6e4def779c926a4e6d90fed1e122d48500c44',
 'compatibility/disk-init-shared-vm-coordinator-contract.json':'80652761c06583c9b2c590777d1b789b06f7a1c4',
 'compatibility/disk-init-shared-usercopy-plan-abi.json':'3285c198944e18b4748ad07316ce5ae26b725d91',
 'compatibility/disk-init-shared-usercopy-transfer-abi.json':'0168c43330fcfbc85fa1b75944c9b4693ed9899e',
 'tools/hia_vm_views_overlay.py':'2e070db2beb39ae3cb7757adc8e79e5ca92041ad',
 'tools/hia_user_views_overlay.py':'41e97fc17ad51e97996dbea3cea1fae9279ef978',
 'tools/vm_views_contract.py':'30323355710870075cb8793e573262cd9f5afaf1',
 'tools/userviews_contract.py':'8b3321778f88e19c44f19d63df2f68e7519c6c02',
 'tests/test_hia_user_views.py':'f2a060d67f8e5263c227338346d8209b34808c99',
 'compatibility/hia-vm-views-toolchain-lock.json':'765e65820585c25c1eb308ffc884d109d7d09671',
 'compatibility/hia-user-views-toolchain-lock.json':'15489480105ca0f78c735527f211e81139d49a10',
 'src/disk_init_anon_start.hepta':'57ae8e6be7e864619db6ddd259dcd0826b65e881',
 'compatibility/disk-init-anon-start-abi.json':'0c6936799b8c82d883fe43b032f06e6fb63b1d32',
 'tools/hia_anoncall_overlay.py':'c59ea71c6834d1e28f2b55ee9f2ebbaf2b7e5157',
 'tools/anoncall_contract.py':'55c8d95c459fa6cf33d20a08de25830895309565',
 'tests/test_hia_anoncall.py':'751f88712f493bed3845b50aa1285de862f75597',
 'compatibility/hia-anoncall/toolchain-lock.json':'38008ca75056e2218c7b1b9b639fd850468148e7',
 'tests/disk_init_anon_start_build_support.py':'3d18c8a1bbb89e00885eba53fa6053e5851a0e51',
 'arch/x86_64/disk_init_boot.S':'1d47d0f3d0ad61a241a55cf111b840a7236d21a5',
 'src/disk_init_shared_vm_seed.hepta':'55575752a972bad512dfb0aec52dc80260ca6d60',
 'compatibility/disk-init-shared-vm-seed-abi.json':'5c0196869bb4c6440c5cbe38f9187684728dcc77',
}
VM_EXPORT='native_disk_init_vm_frame'
INIT_EXPORT='native_disk_init_anon_init'
UC_EXPORT='native_disk_init_shared_usercopy_frame'
UC_STABLE_EXPORT='native_disk_init_usercopy_frame'
RENAME={
 'native_disk_init_usercopy_frame':UC_EXPORT,
 'native_disk_init_usercopy_plan':'native_disk_init_shared_usercopy_plan',
}
OLD_PATH_BOUND='  route_v956:u64 = const() {"value":1073774592}\n'
NEW_PATH_BOUND='  route_v956:u64 = const() {"value":1074036736}\n'
HELPERS=['vf_adapter','vf_read_req','vf_read_frame','vf_write_word','vf_adapter_apply']
COORDINATOR_EXPORTS=['native_disk_init_shared_anon_init','native_disk_init_shared_anon_syscall','native_disk_init_brk_syscall']
TYPE_IDS={'u64':1,'usize':2,'u32':3,'readbuf':6,'mutbuf':7}
EFFECT_BITS={'read':2,'write':4,'trap':8,'privilege':16}
PRIOR_COMPOSED_VM={'bytes':219429,'sha256':'27e93c4bf2fce4889b6c4b87df375d811d2dbcee207d47fc33b668fcc44d0412','git_blob':'203fcd1f32bc790982aa93789e1be76cd9e20812'}
PRIOR_COMPOSED_UC={'bytes':170242,'sha256':'7b0921f713660c011596998a707e57138ed709be518441121c53e5c49cadbcef','git_blob':'bae4a9d44c89b20ffa9851e30ee228e59d11bce2'}
PRIOR_INITIALIZER_VM={'bytes':219748,'sha256':'8b8f6c06e2be2dce4ca9a6979f1c99149b9ed10f63df2be7f4732301ad4c6a51','git_blob':'975bce3a9f52088cfe7e2e9dbd2a0ec1503813f3'}
INITIALIZER_WRAPPER='''fn native_disk_init_anon_init(pool:readbuf,claim:readbuf,context:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(pool:readbuf,claim:readbuf,context:mutbuf)
  status:u64 = call(pool,claim,context) {"function":"native_disk_init_shared_anon_init"}
  ret(status)
end
'''
USERCOPY_ROLE_WRAPPER='''fn native_disk_init_usercopy_frame(raw:mutbuf,user:mutbuf,context:mutbuf) -> (u32) effects(privilege,read,write,trap) entry(start)
block start(raw:mutbuf,user:mutbuf,context:mutbuf)
  status:u32 = call(raw,user,context) {"function":"native_disk_init_shared_usercopy_frame"}
  ret(status)
end
'''

def require(ok,detail):
 if not ok:raise ValueError(detail)

def identity(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
         'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def once(source,old,new):
 require(source.count(old)==1,'unique source replacement: '+old[:100])
 return source.replace(old,new,1)

def functions(source):
 matches=list(re.finditer(r'^fn (\w+)\([^\n]*\n.*?^end\n',source,re.M|re.S))
 result={m[1]:m[0] for m in matches}
 require(len(result)==len(matches) and len(result)>0,'complete unique functions')
 tail=source[source.index('fn '):]
 require(''.join(m[0] for m in matches)==tail,'complete canonical function bodies')
 return result

def params(text):
 if not text:return []
 pairs=[x.split(':') for x in text.split(',')]
 require(all(len(p)==2 and re.fullmatch(r'\w+',p[0]) for p in pairs),'typed parameters')
 return [(p[0],p[1]) for p in pairs]

def inventory(source):
 require(source.endswith('\n') and '\r' not in source and all(line.strip() for line in source.splitlines()),'canonical nonblank LF source')
 funcs=functions(source);signatures={};imports={}
 for line in source.splitlines():
  m=re.fullmatch(r'import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)',line)
  if m:
   require(m[1] not in signatures,'duplicate import')
   signatures[m[1]]=([x for x in m[2].split(',') if x],m[3]);imports[m[1]]=line
 for name,body in funcs.items():
  m=re.fullmatch(r'fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)',body.splitlines()[0])
  require(m is not None and name not in signatures,'function signature')
  signatures[name]=([t for _,t in params(m[2])],m[3])
 counts={'functions':len(funcs),'imports':len(imports),'blocks':0,'value_instructions':0,'terminators':0,'calls':0,'typed_CFG_edges':0}
 graph={n:[] for n in funcs};blocks_by_function={}
 for name,body in funcs.items():
  block_matches=list(re.finditer(r'^block (\w+)\(([^)]*)\)\n(.*?)(?=^block |^end\n)',body,re.M|re.S))
  blocks={m[1]:params(m[2]) for m in block_matches}; require(len(blocks)==len(block_matches),'unique block names')
  entry=re.search(r'entry\((\w+)\)',body.splitlines()[0])[1]
  require(entry in blocks and [t for _,t in blocks[entry]]==signatures[name][0],'entry block parameter agreement')
  edges=[]
  for block in block_matches:
   local=dict(params(block[2]));lines=block[3].splitlines();require(lines,'nonempty block')
   counts['blocks']+=1
   for line in lines[:-1]:
    m=re.fullmatch(r'  (?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?',line)
    require(m is not None,'canonical instruction '+line)
    target,kind,discard,op,argtext,attrs=m.groups()
    args=argtext.split(',') if argtext else []
    require(all(a in local for a in args),'undefined block-local argument: '+line)
    if op=='call':
     fn=json.loads(attrs)['function'];require(fn in signatures,'unresolved source callee')
     argtypes,result=signatures[fn]
     require([local[a] for a in args]==argtypes and kind==result,'typed source call: '+line)
     graph[name].append(fn);counts['calls']+=1
    if discard is None:
     require(target not in local,'duplicate local SSA name: '+line);local[target]=kind
    counts['value_instructions']+=1
   term=lines[-1];counts['terminators']+=1
   def edge(label,argtext):
    args=argtext.split(',') if argtext else []
    require(label in blocks and all(a in local for a in args),'unknown CFG target/argument')
    require([local[a] for a in args]==[t for _,t in blocks[label]],'typed CFG edge')
    edges.append((block[1],label));counts['typed_CFG_edges']+=1
   if term.startswith('  jump '):
    m=re.fullmatch(r'  jump (\w+)\(([^)]*)\)',term);require(m is not None,'jump');edge(m[1],m[2])
   elif term.startswith('  branch '):
    m=re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)',term)
    require(m is not None and local.get(m[1])=='bool','branch condition');edge(m[2],m[3]);edge(m[4],m[5])
   else:
    m=re.fullmatch(r'  ret\((\w+)\)',term);require(m is not None and local.get(m[1])==signatures[name][1],'typed return')
  reached=set();work=[entry]
  while work:
   node=work.pop()
   if node in reached:continue
   reached.add(node);work.extend(b for a,b in edges if a==node)
  require(reached==set(blocks),'unreachable source block')
  blocks_by_function[name]={'blocks':list(blocks),'edges':edges}
 return {'counts':counts,'function_order':list(funcs),'import_signatures':imports,
         'call_graph':graph,'CFG':blocks_by_function,'structural_type_scope':'Calls, block arguments, returns and defined SSA uses; not the compiler borrow/effect verifier.'}

def literal_assignment(raw,name):
 tree=ast.parse(raw)
 rows=[n for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id==name]
 require(len(rows)==1,'one frozen literal assignment '+name)
 return ast.literal_eval(rows[0].value)

def source_contract(source,stats,section,magic,contract):
 funcs=functions(source);declared={};effects={}
 for name,body in funcs.items():
  m=re.fullmatch(r'fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)',body.splitlines()[0])
  types=[t for _,t in params(m[2])];effect_names=m[4].split(',') if m[4] else []
  require(len(effect_names)==len(set(effect_names)) and set(effect_names)<=set(EFFECT_BITS),'exact function effect vocabulary')
  declared[name]=(types,m[3],sum(EFFECT_BITS[e] for e in effect_names));effects[name]=set(effect_names)
 imports={}
 for name,line in stats['import_signatures'].items():
  m=re.fullmatch(r'import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)',line)
  types=m[2].split(',') if m[2] else [];effect_names=m[4].split(',') if m[4] else []
  require(len(effect_names)==len(set(effect_names)) and set(effect_names)<=set(EFFECT_BITS),'exact import effect vocabulary')
  require(sum(2 if t in ('readbuf','mutbuf') else 1 for t in types)<=6,'six-word import ABI')
  declared[name]=(types,m[3],sum(EFFECT_BITS[e] for e in effect_names));effects[name]=set(effect_names)
  calls=sum(callee==name for callees in stats['call_graph'].values() for callee in callees)
  imports[name]={'parameters':[TYPE_IDS[t] for t in types],'result':TYPE_IDS[m[3]],'effects':declared[name][2],'call_sites':calls}
 for caller,callees in stats['call_graph'].items():
  require(all(effects[callee]<=effects[caller] for callee in callees),'source transitive effect inclusion '+caller)
 headers=re.findall(r'^exports\(([^)]*)\)$',source,re.M);require(len(headers)==1,'one export declaration')
 export_order=headers[0].split(',');require(len(export_order)==len(set(export_order)) and set(export_order)<=set(funcs),'unique defined exports')
 # The contract observer's six-register-word rule is for public metadata.
 # Private HIA functions use the original internal calling convention; two
 # unchanged usercopy helpers already have four parameters totaling seven
 # view-expanded words and are not new foreign ABI exports.
 require(all(sum(2 if t in ('readbuf','mutbuf') else 1 for t in declared[name][0])<=6 for name in export_order),'six-word export ABI')
 exports={name:{'parameters':[TYPE_IDS[t] for t in declared[name][0]],'result':TYPE_IDS[declared[name][1]],'effects':declared[name][2],'call_sites':0} for name in export_order}
 records=len(exports)+len(imports)
 return {'section':section,'magic':magic,'contract':contract,'record_bytes':320,'records':records,
         'expected_metadata_bytes':32+320*records,'source_export_order':export_order,
         'source_import_order':list(stats['import_signatures']),'imports':imports,'exports':exports,
         'external_calls':sum(row['call_sites'] for row in imports.values()),
         'metadata_has_not_been_compiled_or_observed':True}

def original_profile_binding(inputs,vm_contract,uc_contract):
 observations={}
 for kind,metadata,overlay_path,contract_path in (
   ('vm',vm_contract,'tools/hia_vm_views_overlay.py','tools/vm_views_contract.py'),
   ('user',uc_contract,'tools/hia_user_views_overlay.py','tools/userviews_contract.py')):
  table=literal_assignment(inputs[contract_path],'TERMINALS')
  overlay=literal_assignment(inputs[overlay_path],'PRIVILEGED_IMPORTS')
  results={name:1 for name in overlay} if kind=='vm' else literal_assignment(inputs[overlay_path],'PRIVILEGED_RESULTS')
  require(table=={name:(list(types),results[name],30) for name,types in overlay.items()},'unchanged compiler and observer exact terminal agreement')
  lock_path='compatibility/hia-'+kind+'-views-toolchain-lock.json';lock=json.loads(inputs[lock_path])
  expected={name:{'parameters':types,'result':result,'effects':effects,'scalar_words':6} for name,(types,result,effects) in table.items()}
  require(lock['privileged_imports']==expected,'released original exact import table')
  for name,row in metadata['imports'].items():
   shape=(row['parameters'],row['result'],row['effects'])
   if name in table:require(shape==table[name],'full reserved import declaration '+name)
   else:require(row['effects']&16==0,'unknown privileged import '+name)
  observations[kind]={'lock':lock_path,'lock_identity':identity(inputs[lock_path]),
    'compiler_sha256':lock['compiler_sha256'],'compiler_bytes':lock['compiler_bytes'],
    'profile':lock['profile'],'privileged_imports':expected,
    'declarations_within_existing_exact_import_table':True,'compiler_acceptance_not_measured':True}
 user_qualifier=inputs['tests/test_hia_user_views.py'].decode()
 tree=ast.parse(user_qualifier)
 function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='terminal_source_binding')
 body='\n'.join(user_qualifier.splitlines()[function.lineno-1:function.end_lineno])+'\n'
 require('actual_terminal_bodies_bound_by_separate_runtime=True' in body,'separate actual provider body obligation')
 require('physical_ownership_proved_by_compiler=False' in body,'no compiler ownership claim')
 observations['stable_frame_role']={'name':VM_EXPORT,'parameters':['mutbuf','mutbuf','mutbuf'],'result':'u32','effects':30,
  'original_qualifier':PINS['tests/test_hia_user_views.py'],'qualifier_function_identity':identity(body.encode()),
  'actual_v2_provider_requires_separate_source_object_graph_binding':True,'same_name_is_not_qualification':True}
 return observations

def original_initializer_binding(inputs,vm_contract):
 """Bind the old caller's whole source and stable role, without running it."""
 caller_path='src/disk_init_anon_start.hepta'
 caller_source=inputs[caller_path].decode('ascii');caller_functions=functions(caller_source)
 require(list(caller_functions)==['native_disk_init_anon_start','anon_start_read_word','anon_start_write_word'],'complete original caller function set')
 caller_stats=inventory(caller_source)
 require(caller_stats['call_graph']=={'native_disk_init_anon_start':['anon_start_read_word','anon_start_write_word',INIT_EXPORT,'anon_start_write_word'],
   'anon_start_read_word':[],'anon_start_write_word':[]},'complete original caller call graph')
 caller_abi=json.loads(inputs['compatibility/disk-init-anon-start-abi.json'])
 require(caller_abi['source_sha256']==identity(inputs[caller_path])['sha256'],'original caller whole source hash')
 require(caller_abi['exact_root_bytes']==[65600,16] and caller_abi['observation_fields']=={'calls':0,'status':8},'original two roots and both observation words')
 regions={'context':[0,40960],'pool':[40960,12288],'paging_header':[53248,64],'claim':[53312,12288]}
 require(caller_abi['system_regions']==regions and caller_abi['provider_root_bytes']==[12288,12288,40960],'complete original sibling root geometry')
 require(caller_abi['provider']==INIT_EXPORT and caller_abi['provider_parameters']==['readbuf','readbuf','mutbuf']
   and caller_abi['provider_result']=='full u64 preserved without truncation or remapping','unchanged typed initializer transport')
 require(caller_abi['counter_increment']=='u64 wrap immediately before provider' and caller_abi['shape_refusal']==-22,'counter and shape status')
 require(all(caller_abi[k] is True for k in ('shape_refusal_before_any_write','previous_status_preserved_until_provider_returns',
   'read_provider_roots_unchanged','paging_header_untouched','no_outer_zeroing_or_rollback')),'original caller mutation boundary')
 main=caller_functions['native_disk_init_anon_start']
 ordered=['  branch shapes_ok begin(system,observation) invalid()\n',
  '  count:u64 = call(begin_observation,count_at) {"function":"anon_start_read_word"}\n',
  '  next:u64 = int.add.wrap(count,one)\n',
  '  counted:u32 = call(begin_observation,count_at,next) {"function":"anon_start_write_word"}\n',
  '  pool:readbuf = borrow.read_range(init_system,pool_at,pool_bytes)\n',
  '  claim:readbuf = borrow.read_range(init_system,claim_at,claim_bytes)\n',
  '  context:mutbuf = borrow.mut_range(init_system,context_at,context_bytes)\n',
  '  status:u64 = call(pool,claim,context) {"function":"native_disk_init_anon_init"}\n',
  '  _ = loan.end(context)\n','  _ = loan.end(claim)\n','  _ = loan.end(pool)\n',
  '  stored:u32 = call(init_observation,status_at,status) {"function":"anon_start_write_word"}\n','  ret(status)\n']
 require(all(main.count(line)==1 for line in ordered),'exact old caller transport statements')
 require([main.index(line) for line in ordered]==sorted(main.index(line) for line in ordered),'original counter/call/loan/status order')
 require('buffer.load(' not in main and 'buffer.store(' not in main,'caller main does not inspect configuration or directly write owner state')
 require(caller_stats['import_signatures']=={INIT_EXPORT:'import native_disk_init_anon_init(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)'},'one original initializer import')
 signature=([6,6,7],1,30)
 require(literal_assignment(inputs['tools/anoncall_contract.py'],'TERMINALS')=={INIT_EXPORT:signature},'original contract-five terminal table')
 require(literal_assignment(inputs['tools/hia_anoncall_overlay.py'],'PRIVILEGED_IMPORTS')=={INIT_EXPORT:(6,6,7)}
   and literal_assignment(inputs['tools/hia_anoncall_overlay.py'],'PRIVILEGED_RESULTS')=={INIT_EXPORT:1},'unchanged original anoncall compiler role')
 lock=json.loads(inputs['compatibility/hia-anoncall/toolchain-lock.json'])
 expected={INIT_EXPORT:{'parameters':[6,6,7],'result':1,'effects':30,'scalar_words':6}}
 require(lock['profile']=='hepta.hia.program.anoncall.v1' and lock['privileged_imports']==expected,'original released initializer import lock')
 qualification=lock['qualification']['terminal_source_binding']
 require(qualification=={'profile':'hepta.hia.program.anoncall.v1','exact_imports':expected,
   'physical_ownership_proved_by_compiler':False,'actual_terminal_bodies_bound_here':False,'runtime_binding_required':True},'role contract does not bind actual provider body')
 qualifier=inputs['tests/test_hia_anoncall.py'].decode();tree=ast.parse(qualifier)
 node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='terminal_source_binding')
 qualified_body='\n'.join(qualifier.splitlines()[node.lineno-1:node.end_lineno])+'\n'
 require(all(s in qualified_body for s in ('actual_terminal_bodies_bound_here=False','physical_ownership_proved_by_compiler=False','runtime_binding_required=True')),'original qualifier preserves separate runtime obligations')
 require(vm_contract['exports'][INIT_EXPORT]=={'parameters':[6,6,7],'result':1,'effects':30,'call_sites':0},'new same-role contract-three export')
 old_provider=caller_abi['provider_object'];old_binder=inputs['tests/disk_init_anon_start_build_support.py'].decode()
 require(old_provider['source_sha256']=='58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774'
   and old_provider['abi_records']==10 and old_provider['rel32_calls']==11,'original binder is tied to the old provider')
 require(old_provider['source_sha256'] in old_binder and "len(original['records'])==10" in old_binder
   and "len(original['relocations'])==11" in old_binder,'old runtime binder cannot qualify the new provider')
 seed_path='src/disk_init_shared_vm_seed.hepta';seed=json.loads(inputs['compatibility/disk-init-shared-vm-seed-abi.json'])
 require(seed['source_sha256']==identity(inputs[seed_path])['sha256'],'fixed seed source and ABI')
 geometry=seed['declared_owner_geometry']
 require(geometry['envelope_bytes']==65600 and all(geometry[k]==v for k,v in regions.items()),'seed and caller have identical complete owner envelope')
 written=seed['success']['exact_written_ranges']
 require(written==[[0,16],[184,64],[1168,40]],'exact original seed output intervals')
 untouched_initial_gates=[[256,128],[8192,1088],[752,64],[32768,8192]]
 protected=[[4096,4096],regions['pool'],regions['paging_header'],regions['claim']]+untouched_initial_gates
 require(all(0<=at<at+n<=40960 for at,n in written),'seed changes lie within the original mutable context')
 require(all(at+n<=p or p+m<=at for at,n in written for p,m in protected),'seed does not modify original read roots, PMM or initial-empty gates')
 require(seed['success']['untouched_live_fields']['publication']==[256,128]
   and seed['following_owner']=='native_disk_init_shared_anon_init(pool12288,claim12288,context40960)','seed is preparation only')
 coordinator=functions(inputs['src/disk_init_shared_vm_coordinator.hepta'].decode())
 init=coordinator['native_disk_init_shared_anon_init']
 require(re.findall(r'\{"function":"(\w+)"\}',init)==['ac_config','ac_initial_empty','sc_initial_stage','ac_owner_stage','ac_read','ac_read','ac_read','ac_publish','ac_initial_commit'],'original complete shared initializer stage order')
 require('"value":5184' in coordinator['ac_owner_stage'] and '"function":"native_disk_init_combined_ownership"' in coordinator['ac_owner_stage'],'full staged owner union checked')
 require('"function":"native_disk_init_brk_init"' in coordinator['sc_initial_stage'] and '"value":1216' in coordinator['sc_initial_stage'],'private brk initialization retained')
 require('branch native_disk_init_anon_init__v31 commit(' in init and ' internal()' in init,'full-u64 publication-success gate before commit')
 boot=inputs['arch/x86_64/disk_init_boot.S'].decode()
 markers=['memory_start_guard_return:','paging_cr3_reload_return:','exec_start_guard_return:',
   'elf_pages_guard_return:','loader_alias_retire_guard_return:','anon_init_arguments_site:',
   'anon_init_guard_return:','stack_guard_return:','user_context_call_site:']
 require(all(boot.count(m)==1 for m in markers) and [boot.index(m) for m in markers]==sorted(boot.index(m) for m in markers),'original boot order is fixed')
 require('call native_disk_init_shared_vm_seed' not in boot and 'call native_disk_init_anon_start' in boot,'no new boot route is installed')
 return {'name':INIT_EXPORT,'parameters':['readbuf','readbuf','mutbuf'],'result':'u64','effects':30,'machine_argument_words':6,
   'original_caller':{'source':caller_path,'identity':identity(inputs[caller_path]),'ABI':identity(inputs['compatibility/disk-init-anon-start-abi.json']),
    'complete_functions':{n:identity(b.encode()) for n,b in caller_functions.items()},'source_counts':caller_stats['counts'],
    'root_bytes':[65600,16],'system_regions':regions,'observation_fields':{'calls':0,'status':8},
    'configuration_version_checked_by_caller':False,'phase_field_written_by_caller':False,
    'shape_refusal_before_counter_increment':True,'counter_u64_wrap':True,'previous_status_retained_until_provider_return':True,
    'full_u64_provider_return_stored_and_returned':True,'all_three_loans_ended_before_status_publication':True,
    'old_caller_source_not_modified':True,'old_caller_object_not_recompiled_or_observed_here':True},
   'original_compiler_role':{'overlay':identity(inputs['tools/hia_anoncall_overlay.py']),
    'contract':identity(inputs['tools/anoncall_contract.py']),'qualifier':identity(inputs['tests/test_hia_anoncall.py']),
    'qualifier_function':identity(qualified_body.encode()),'lock':identity(inputs['compatibility/hia-anoncall/toolchain-lock.json']),
    'compiler_sha256':lock['compiler_sha256'],'compiler_bytes':lock['compiler_bytes'],
    'exact_role':expected,'actual_provider_body_bound_by_profile':False,'runtime_binding_required':True},
   'seed_compatibility':{'seed_source':identity(inputs[seed_path]),'seed_ABI':identity(inputs['compatibility/disk-init-shared-vm-seed-abi.json']),
    'unchanged_envelope_and_borrow_shapes':True,'exact_seed_written_intervals':written,
    'initial_empty_gate_intervals_not_touched_by_seed':untouched_initial_gates,
    'official_metadata_pool_paging_header_claim_preserved':True,'observation16_is_external_and_must_be_disjoint':True,
    'same_ELF_prefix_required':seed['current_default_ELF_transport'],'absolute_ceiling_is_not_RLIMIT_DATA':True},
   'initialization_sequence':{'wrapper_local_target':'native_disk_init_shared_anon_init','argument_order_unchanged':True,
    'private_brk_state':[1216,64],'staged_combined_ownership':[12288,5184],
    'full_u64_zero_publication_required_before_official_commit':True,
    'official_combined_owner_commit':[4096,5184],'official_brk_commit':[752,64],
    'physical_capacity_not_increased':True,'six_original_claims_and_both_books_still_require_original_combined_validator':True,
    'boot_source':identity(inputs['arch/x86_64/disk_init_boot.S']),'original_boot_markers_in_order':markers,
    'future_seed_position':'after successful loader-alias retirement; before the original anon_start call',
    'seed_return_zero_is_not_initializer_or_runtime_success':True,'no_outer_zeroing_or_rollback_added':True},
   'old_binder':{'identity':identity(inputs['tests/disk_init_anon_start_build_support.py']),
    'pinned_old_provider':old_provider,'new_v2_binder_required':True,'old_binder_not_modified_or_reused_as_v2_qualification':True},
   'required_new_binding':{'caller_contract':5,'provider_contract':3,'exact_parameters':[6,6,7],
    'result':1,'effects':30,'machine_argument_words':6,'unique_v2_provider_required':True,
    'original_caller_full_text_metadata_and_single_relocation_must_be_retained':True,
    'complete_new_provider_source_object_text_metadata_and_dependency_graph_must_be_bound':True,
    'original_caller_object_preservation_not_yet_observed':True,'runtime_stack_and_physical_publication_unqualified':True},
   'same_symbol_alone_is_not_authority_or_qualification':True,'compiler_invocations':0,'subject_entries':0,'default_runtime_activation':False}

def original_usercopy_call_binding(inputs,uc_contract):
 assembly=inputs['arch/x86_64/disk_init_boot.S'].decode('ascii')
 arguments='''bridge_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq system_context(%rip),%r8
    movl $122880,%r9d
bridge_call_site:
    call native_disk_init_usercopy_frame
bridge_call_return:
    cmpl $16,%eax
    je process_exit
    testl %eax,%eax
    jne fatal_status
'''
 require(assembly.count(arguments)==1,'complete original frame call and result guard')
 require(len(re.findall(r'^\s+call native_disk_init_usercopy_frame$',assembly,re.M))==1,'unique original usercopy frame call')
 signature={'parameters':[7,7,7],'result':3,'effects':30,'call_sites':0}
 require(uc_contract['exports'][UC_EXPORT]==uc_contract['exports'][UC_STABLE_EXPORT]==signature,'identical stable and implementation signatures')
 original=json.loads(inputs['compatibility/disk-init-usercopy-frame-abi.json'])
 require(original['root_bytes']==[160,4096,122880] and original['export']==UC_STABLE_EXPORT,'original root sizes and exported role')
 return {'original_assembly_git_blob':PINS['arch/x86_64/disk_init_boot.S'],
   'original_call_and_guard_source':identity(arguments.encode()),'original_call_count':1,
   'export':UC_STABLE_EXPORT,'local_callee':UC_EXPORT,'signature':signature,
   'root_bytes':[160,4096,122880],'argument_registers':['rdi','rsi','rdx','rcx','r8','r9'],
   'outer_control_result_bits':32,'original_control_result_consumed_in_EAX':True,
   'original_status_16_exit_zero_continue_other_fatal_preserved':True,
   'full_u64_syscall_result_remains_in_original_raw_frame_offset112':True,
   'wrapper_has_one_local_call_and_same_u32_return':True,
   'new_imports_root_access_or_additional_gates':False,
   'unique_v2_object_must_replace_old_v1_usercopy_frame_object':True,
   'full_actual_callsite_object_text_relocation_and_stack_binding_required':True,
   'source_name_agreement_alone_qualifies_runtime':False,
   'assembly_source_changed':False,'runtime_activation':False}

def generate(inputs):
 text={n:b.decode('ascii') for n,b in inputs.items() if n.endswith('.hepta')}
 original_vm=text['src/disk_init_vm_frame.hepta'];original_uc=text['src/disk_init_usercopy_frame.hepta']
 vm_functions=functions(original_vm);uc_functions=functions(original_uc)
 coordinator_source=text['src/disk_init_shared_vm_coordinator.hepta']
 coordinator=functions(coordinator_source)
 require(len(coordinator)==64,'complete original 64-function v2 coordinator')
 require(not (set(coordinator)&(set(HELPERS)|{VM_EXPORT,INIT_EXPORT})),'no private or public function collision')
 frame=vm_functions['native_disk_init_vm_frame']
 old_number='  branch route_v23 process(nraw,ncontext) ordinary(nraw,nuser,ncontext)\n'
 new_number=('  shared_brk_number:u64 = const() {"value":12}\n'
             '  shared_is_brk:bool = compare.eq(route_v15,shared_brk_number)\n'
             '  shared_is_vm:bool = bool.or(route_v23,shared_is_brk)\n'
             '  branch shared_is_vm process(nraw,ncontext) ordinary(nraw,nuser,ncontext)\n')
 frame=once(frame,old_number,new_number)
 old_execute=re.search(r'^block execute\(.*?(?=^block prepare_result\()',frame,re.M|re.S)[0]
 anon=once(old_execute,'block execute(','block execute_anon(')
 anon=once(anon,'{"function":"native_disk_init_anon_syscall"}','{"function":"native_disk_init_shared_anon_syscall"}')
 brk=once(old_execute,'block execute(','block execute_brk(')
 brk=once(brk,'{"function":"native_disk_init_anon_syscall"}','{"function":"native_disk_init_brk_syscall"}')
 brk=re.sub(r'\broute_v(\d+)\b',r'shared_brk_v\1',brk)
 brk=re.sub(r'\beraw\b','shared_braw',brk);brk=re.sub(r'\becontext\b','shared_bcontext',brk)
 dispatch=('block execute(shared_draw:mutbuf,shared_dcontext:mutbuf)\n'
           '  shared_number_at:usize = const() {"value":392}\n'
           '  shared_number:u64 = call(shared_dcontext,shared_number_at) {"function":"vf_read_frame"}\n'
           '  shared_brk_request:u64 = const() {"value":12}\n'
           '  shared_brk_selected:bool = compare.eq(shared_number,shared_brk_request)\n'
           '  branch shared_brk_selected execute_brk(shared_draw,shared_dcontext) execute_anon(shared_draw,shared_dcontext)\n')
 frame=once(frame,old_execute,dispatch+anon+brk)
 require(frame.startswith('fn '+VM_EXPORT+'('),'retain the actual stable VM frame role')
 old_exports='exports('+','.join(COORDINATOR_EXPORTS)+')\n'
 new_exports='exports('+','.join(COORDINATOR_EXPORTS+[VM_EXPORT])+')\n'
 bridge_import='import native_vfs_frame_bridge(mutbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n'
 coordinator_header=coordinator_source[:coordinator_source.index('fn ')]
 require(coordinator_source.startswith('hia-asm.v1 hepta.hia.program.vmviews.v1 selfhost_elf\n'),'original coordinator profile')
 header=once(coordinator_header,old_exports,new_exports)+bridge_import
 coordinator_body=coordinator_source[len(coordinator_header):]
 frame_suffix=''.join(vm_functions[n] for n in HELPERS[:-1])+frame+vm_functions[HELPERS[-1]]
 vm=header+coordinator_body+frame_suffix
 # Remove only the explicit appended frame and header edits: all original
 # coordinator bytes, including its complete declaration list, must return.
 inverse_coordinator=once(vm[:-len(frame_suffix)],bridge_import,'')
 inverse_coordinator=once(inverse_coordinator,new_exports,old_exports)
 require(inverse_coordinator==coordinator_source,'complete v2 coordinator source inverse equality')
 require(all(functions(vm)[n]==body for n,body in coordinator.items()),'all 64 coordinator function bodies unchanged')
 # The reverse transform checks every original route byte, not selected lines.
 inverse=frame
 inverse=once(inverse,dispatch+anon+brk,old_execute);inverse=once(inverse,new_number,old_number)
 require(inverse==vm_functions['native_disk_init_vm_frame'],'complete original VM route inverse equality')
 prior_vm=vm
 require(identity(prior_vm.encode())==PRIOR_COMPOSED_VM,'complete frozen four-export source recovered before extension')
 initializer_exports='exports('+','.join(COORDINATOR_EXPORTS+[VM_EXPORT,INIT_EXPORT])+')\n'
 vm=once(prior_vm,new_exports,initializer_exports)+INITIALIZER_WRAPPER
 inverse_prior=once(vm[:-len(INITIALIZER_WRAPPER)],initializer_exports,new_exports)
 require(inverse_prior==prior_vm and identity(inverse_prior.encode())==PRIOR_COMPOSED_VM,'complete four-export source inverse equality')
 require(all(functions(vm)[name]==body for name,body in functions(prior_vm).items()),'all 70 prior composed function bodies unchanged')
 require(functions(vm)[INIT_EXPORT]==INITIALIZER_WRAPPER,'only the fixed local initializer wrapper was appended')
 require(identity(vm.encode())==PRIOR_INITIALIZER_VM,'entire reviewed five-export VM source remains unchanged')
 uc=original_uc
 rename_counts={}
 for old,new in RENAME.items():
  rename_counts[old]=len(re.findall(r'\b'+re.escape(old)+r'\b',uc))
  require(rename_counts[old]>0,'missing original usercopy symbol')
  uc=re.sub(r'\b'+re.escape(old)+r'\b',new,uc)
 require(rename_counts=={'native_disk_init_usercopy_frame':2,'native_disk_init_usercopy_plan':6},'exact symbol occurrence counts')
 require(len(re.findall(r'\bnative_disk_init_vm_frame\b',uc))==2,'retained stable VM frame import and call')
 require('native_disk_init_shared_vm_frame' not in uc,'no unsupported privileged VM frame alias')
 uc=once(uc,OLD_PATH_BOUND,NEW_PATH_BOUND)
 inverse_uc=once(uc,NEW_PATH_BOUND,OLD_PATH_BOUND)
 for old,new in reversed(list(RENAME.items())):inverse_uc=re.sub(r'\b'+re.escape(new)+r'\b',old,inverse_uc)
 require(inverse_uc==original_uc,'complete original usercopy inverse equality')
 require(identity(uc.encode())==PRIOR_COMPOSED_UC,'entire prior usercopy source unchanged by initializer extension')
 prior_uc=uc
 prior_uc_exports='exports('+UC_EXPORT+')\n'
 stable_uc_exports='exports('+UC_EXPORT+','+UC_STABLE_EXPORT+')\n'
 require(UC_STABLE_EXPORT not in functions(prior_uc),'new stable role does not collide')
 uc=once(prior_uc,prior_uc_exports,stable_uc_exports)+USERCOPY_ROLE_WRAPPER
 recovered_uc=once(uc[:-len(USERCOPY_ROLE_WRAPPER)],stable_uc_exports,prior_uc_exports)
 require(recovered_uc==prior_uc and identity(recovered_uc.encode())==PRIOR_COMPOSED_UC,'entire preceding usercopy source recovered by wrapper inverse')
 require(all(functions(uc)[name]==body for name,body in functions(prior_uc).items()),'all 28 preceding usercopy function bodies unchanged')
 require(functions(uc)[UC_STABLE_EXPORT]==USERCOPY_ROLE_WRAPPER,'only the fixed usercopy role wrapper appended')
 require(uc.count('{"function":"native_disk_init_usercopy"}')==5,'five unchanged typed transfer calls')
 plan_abi=json.loads(inputs['compatibility/disk-init-shared-usercopy-plan-abi.json'])
 transfer_abi=json.loads(inputs['compatibility/disk-init-shared-usercopy-transfer-abi.json'])
 require(plan_abi['root_bytes']==[64,65600,192] and transfer_abi['root_bytes']==[192,65600,4096],'compatible original v2 provider roots')
 require(plan_abi['request']['version']==1 and plan_abi['plan']['version']==transfer_abi['plan_version']==2,'v1 request/v2 plan contract')
 require(plan_abi['plan']['header_fields'][5:]==['permitted_prefix','segment_count','global_mapping_epoch'],'retained prefix/count offsets')
 require(plan_abi['heap_window']==[1073774592,1074036736] and transfer_abi['linked_export']=='native_disk_init_usercopy','actual heap boundary and linked transfer alias')
 vm_stats=inventory(vm);uc_stats=inventory(uc)
 require(all(n in coordinator for n in ('native_disk_init_shared_anon_syscall','native_disk_init_brk_syscall')),'actual coordinator exports')
 coordinator_stats=inventory(coordinator_source)
 expected_vm_imports={**coordinator_stats['import_signatures'],'native_vfs_frame_bridge':bridge_import.rstrip('\n')}
 require(vm_stats['import_signatures']==expected_vm_imports,'complete unchanged coordinator imports plus one ordinary frame bridge')
 require(vm_stats['counts']['functions']==71 and vm_stats['counts']['imports']==11,'complete composed function and import counts')
 vm_contract=source_contract(vm,vm_stats,'.hia.vabi','HIAVMW01',3)
 uc_contract=source_contract(uc,uc_stats,'.hia.uabi','HIAUVW01',4)
 coordinator_contract=json.loads(inputs['compatibility/disk-init-shared-vm-coordinator-abi.json'])['metadata']
 require({name:vm_contract['imports'][name] for name in coordinator_contract['imports']}==coordinator_contract['imports'],'every original coordinator import shape and count unchanged')
 require({name:vm_contract['exports'][name] for name in COORDINATOR_EXPORTS}==coordinator_contract['exports'],'every original coordinator export shape unchanged')
 require(vm_contract['external_calls']==19 and vm_contract['records']==16 and vm_contract['expected_metadata_bytes']==5152,'exact composed VM metadata and relocation counts')
 require(vm_contract['exports'][VM_EXPORT]=={'parameters':[7,7,7],'result':3,'effects':30,'call_sites':0},'stable frame export shape')
 require(uc_contract['imports'][VM_EXPORT]=={'parameters':[7,7,7],'result':3,'effects':30,'call_sites':1},'stable frame import shape and one site')
 require(uc_contract['records']==21 and uc_contract['expected_metadata_bytes']==6752 and uc_contract['external_calls']==35,'exact two-export usercopy metadata')
 require(uc_stats['counts']=={'functions':29,'imports':19,'blocks':233,'value_instructions':2103,'terminators':233,'calls':412,'typed_CFG_edges':289},'exact usercopy wrapper source counts')
 profile_binding=original_profile_binding(inputs,vm_contract,uc_contract)
 initializer_binding=original_initializer_binding(inputs,vm_contract)
 usercopy_call_binding=original_usercopy_call_binding(inputs,uc_contract)
 profile_binding['stable_initializer_role']=initializer_binding['original_compiler_role']
 initializer_derivation={'prior_four_export_source':PRIOR_COMPOSED_VM,'prior_usercopy_source':PRIOR_COMPOSED_UC,
    'prior_four_export_review':'970c85e53b12ae4c50454f17ff2a3dde1388fb1a',
    'complete_prior_VM_source_recovered_by_removing_wrapper_and_export':True,
    'all_70_prior_function_bodies_unchanged':True,'prior_usercopy_source_before_stable_role_extension_entirely_unchanged':True,
    'only_new_function':INIT_EXPORT,'wrapper_identity':identity(INITIALIZER_WRAPPER.encode()),
    'wrapper_local_callee':'native_disk_init_shared_anon_init','wrapper_has_one_call_and_full_u64_return':True,
    'wrapper_has_no_additional_root_reads_writes_or_gates':True,'new_external_privileged_imports':False,
    'original_anoncall_caller_and_boot_sources_unchanged':True,'original_compiler_profiles_and_locks_unchanged':True}
 frozen_helpers={n:identity(vm_functions[n].encode()) for n in HELPERS}
 frozen_coordinator_functions={n:identity(body.encode()) for n,body in coordinator.items()}
 dependency_ids={n:identity(b) for n,b in sorted(inputs.items())}
 vm_path='src/disk_init_shared_vm_frame.hepta';uc_path='src/disk_init_shared_usercopy_frame.hepta'
 vm_abi=copy.deepcopy(json.loads(inputs['compatibility/disk-init-vm-frame-abi.json']))
 vm_abi.update(schema='heptakernel.disk-init-shared-vm-frame-abi.v4',source=vm_path,
   source_sha256=identity(vm.encode())['sha256'],export=VM_EXPORT,vm_numbers=[9,10,11,12],
    exports=COORDINATOR_EXPORTS+[VM_EXPORT,INIT_EXPORT],context_version=2,
   coordinator_internal_same_object=True,new_privileged_imports=False,
   route_body_sha256=identity(frame.encode())['sha256'],runtime_qualified=False,
   coordinator={'source':'src/disk_init_shared_vm_coordinator.hepta',
    'git_blob':PINS['src/disk_init_shared_vm_coordinator.hepta'],
    'source_sha256':dependency_ids['src/disk_init_shared_vm_coordinator.hepta']['sha256'],
    'internal_route_calls':['native_disk_init_shared_anon_syscall','native_disk_init_brk_syscall'],
    'same_object_exports':COORDINATOR_EXPORTS,'function_count':64,'bodies_unchanged':True,
    'bodies_copied_into_frame':True,'complete_original_source_recovered_by_inverse':True,
     'header_changes':['append stable VM-frame export','append stable initializer export','append one ordinary VFS frame import'],
    'separate_coordinator_object_must_not_be_linked':True,
    'complete_provider_binding_required_before_activation':True},
   brk_route={'number':12,'request_bytes_are_raw_saved_RDI':True,'full_u64_result_preserved':True,
    'provider_is_existing_bounded_shared_coordinator':True,'new_linux_admission_components_composed':False,
    'getrlimit_setrlimit_or_authenticated_lock_facts_implemented':False},
   source_qualification={'structural_calls_and_CFG_checked':True,'native_compiler_invocations':0,
    'subject_entries':0,'native_prelink_qualified':False,'full_caller_stack_qualified':False},
   metadata=vm_contract,source_counts=vm_stats['counts'],original_profile_binding=profile_binding['vm'],
   stable_frame_role=profile_binding['stable_frame_role'],
    stable_initializer_role=initializer_binding,initializer_source_derivation=initializer_derivation,
    provider_resolution_policy={'required_unique_export_owners':{name:vm_path for name in COORDINATOR_EXPORTS+[VM_EXPORT,INIT_EXPORT]},
    'required_provider_source_identity':identity(vm.encode()),
    'incompatible_provider_sources':['src/disk_init_vm_frame.hepta','src/disk_init_shared_vm_coordinator.hepta'],
    'v1_same_name_body_must_not_satisfy_v2_import':True,'exact_object_and_linked_text_binding_required':True,
    'source_only_does_not_enforce_final_link_graph':True},
   actual_current_task_resolver=False,kernel_owned_MM_pin=False,default_runtime_activation=False)
 vm_abi['limits'] += ['Requires the complete initialized v2 ownership producer and matching usercopy consumers.',
  'The process32 stop gate is retained; it is not the new init-owner or a current-task authentication mechanism.',
  'Syscall 12 dispatches existing bounded brk preparation; Linux data-limit, mmap and locking admission remain to be composed.',
  'Default runtime wiring and every existing v1 module remain unchanged.',
  'The original stable frame ABI role is retained; its name alone does not qualify this v2 implementation.',
   'All 64 coordinator bodies are part of this object. A second standalone coordinator object or the v1 VM frame must not be added to the same graph.',
   'The unchanged anoncall caller is source-compatible after successful seed preparation, but its old binder fixes a different provider source and must not be reused as v2 qualification.',
   'The new stable initializer wrapper keeps the complete full-u64 local call; seed success, provider success and a live initialized v2 runtime remain separate obligations.']
 uc_abi=copy.deepcopy(json.loads(inputs['compatibility/disk-init-usercopy-frame-abi.json']))
 old_wrapper=uc_abi.pop('wrapper_sha256',None)
 uc_abi.update(schema='heptakernel.disk-init-shared-usercopy-frame-abi.v4',source=uc_path,
   source_sha256=identity(uc.encode())['sha256'],export=UC_EXPORT,exports=[UC_EXPORT,UC_STABLE_EXPORT],
   stable_usercopy_role=usercopy_call_binding,
   legacy_and_other_syscall_provider=VM_EXPORT,context_version=2,runtime_qualified=False,native_prelink_gate=False,
   ordinary_providers_unchanged=False,retained_vfs_providers_unchanged=True,
   ordinary_planner_replaced_by_frozen_v2_component=True,
   source_derivation={'complete_inverse_equals_original':True,'original_git_blob':PINS['src/disk_init_usercopy_frame.hepta'],
     'inverse_first_removes_stable_role_wrapper_and_export':True,
     'preceding_shared_source':PRIOR_COMPOSED_UC,'all_28_preceding_function_bodies_unchanged':True,
     'stable_wrapper_identity':identity(USERCOPY_ROLE_WRAPPER.encode()),
     'symbol_map':RENAME,'symbol_occurrences':rename_counts,'one_pathname_upper_bound_change':[1073774592,1074036736],
     'stable_VM_frame_import_and_call_unchanged':True,'stable_VM_frame_symbol_occurrences':2,
     'original_wrapper_sha256_for_provenance_only':old_wrapper},
   shared_provider_binding={
     VM_EXPORT:{'source':vm_path,'source_sha256':identity(vm.encode())['sha256'],
         'git_blob':identity(vm.encode())['git_blob'],'stable_ABI_role':True,
         'v1_same_name_provider_forbidden':True,'unique_matching_v2_provider_required':True},
     'native_disk_init_shared_usercopy_plan':{'source':'src/disk_init_shared_usercopy_plan.hepta',
         'git_blob':PINS['src/disk_init_shared_usercopy_plan.hepta'],'ABI_git_blob':PINS['compatibility/disk-init-shared-usercopy-plan-abi.json']},
     'native_disk_init_usercopy':{'source':'src/disk_init_shared_usercopy_transfer.hepta',
         'git_blob':PINS['src/disk_init_shared_usercopy_transfer.hepta'],'ABI_git_blob':PINS['compatibility/disk-init-shared-usercopy-transfer-abi.json'],
         'native_symbol':'f0','required_linked_alias':'native_disk_init_usercopy','plan_version':2,
         'v1_transfer_must_not_resolve_this_import':True,'no_new_shared_transfer_symbol_invented':True}},
   metadata=uc_contract,source_counts=uc_stats['counts'],original_profile_binding=profile_binding['user'],
   actual_provider_resolution_qualified=False,
   default_runtime_activation=False,source_compiler_qualified=False,full_caller_stack_qualified=False)
 uc_abi['pathname_input']['owned_start_windows']=[[1073741824,1074036736],[1075838976,1076101120]]
 uc_abi['limits']=[s.replace('unchanged VM frame owner','shared VM frame owner') for s in uc_abi['limits']]
 uc_abi['limits'] += ['The expanded pathname window is only a candidate routing envelope; the v2 planner still verifies actual page ownership, holes and permissions.',
  'The stable VM-frame and unchanged transfer imports must resolve uniquely to their frozen v2 providers; v1 objects with the same names are incompatible.',
  'Retained VFS/vector component facts describe source lineage and do not qualify the new composed runtime object graph.',
  'The stable usercopy frame role forwards one local call with the unchanged three views and u32 control result. Original assembly and actual caller text/relocations still require exact final binding.',
  'The old v1 usercopy frame object must not coexist with this module in the selected graph; both usercopy exports have one unique v2 owner.',
  'No source-copy transformation establishes runtime task/MM identity or permits default activation.']
 proof={'schema':'heptakernel.shared-frames-conditional-source-derivation.v4','status':'SOURCE_DERIVATION_AND_STRUCTURAL_CHECK_PASS',
  'dependencies':dependency_ids,'source_bindings':{vm_path:identity(vm.encode()),uc_path:identity(uc.encode())},
  'unchanged_VM_helpers':frozen_helpers,'original_VM_route_fully_recovered_by_inverse':True,
  'unchanged_coordinator_functions':frozen_coordinator_functions,
  'original_coordinator_whole_source_recovered_by_inverse':True,
  'coordinator_bodies_count':64,'same_object_coordinator':True,
  'original_usercopy_fully_recovered_by_inverse':True,'usercopy_symbol_occurrences':rename_counts,
  'entire_five_export_VM_source_unchanged':True,'preceding_five_export_VM_source':PRIOR_INITIALIZER_VM,
  'stable_usercopy_role_and_original_caller_compatibility':usercopy_call_binding,
  'usercopy_stable_wrapper_derivation':{'preceding_source':PRIOR_COMPOSED_UC,
    'remove_wrapper_and_export_recovers_complete_preceding_source':True,
    'all_28_preceding_function_bodies_unchanged':True,'only_new_function':UC_STABLE_EXPORT,
    'wrapper_identity':identity(USERCOPY_ROLE_WRAPPER.encode()),'new_imports':0},
  'stable_VM_frame_import_and_call_unchanged':True,'stable_VM_frame_symbol_occurrences':2,
  'usercopy_pathname_upper_bound_changes':1,'retained_transfer_import_calls':5,
  'VM_inventory':vm_stats,'usercopy_inventory':uc_stats,
  'VM_metadata_expectation':vm_contract,'usercopy_metadata_expectation':uc_contract,
  'original_profile_declaration_binding':profile_binding,
   'initializer_source_derivation':initializer_derivation,
   'stable_initializer_role_and_original_caller_compatibility':initializer_binding,
  'superseded_independent_import_candidate':{
   'VM_source_sha256':'347bd0bb8cd488d73acfc3559f2aeb3892ce2068a72b9447832a9688d0cac3cf',
   'usercopy_source_sha256':'5a1ac15d6d241c4bb1bee39dd5c4c988371000ef95946daf5870bf98efceb689',
   'static_review_git_blob':'5c1d39fb743a6108e3866cedc1577e485260a5f2',
   'issue':'The original profiles refuse new external privileged coordinator/frame names.',
   'observation_kind':'Static original compiler source/contract review; no new compiler invocation.',
   'source_preserved_separately':True},
  'source_argument_flow':{'syscall_number':'low 32 bits of raw frame offset 112, captured as before at saved offset 79136',
   'arguments_saved_offsets':[79160,79168,79176,79200,79184,79192],
   'coordinator_request_offsets':[400,408,416,424,432,440],
   'process32_offset':79280,'capture_before_provider':True,'one_selected_coordinator_call_on_VM_dispatch':True,
   'all_range_loans_ended_before_result_publication':True,'full_u64_coordinator_result_written_without_narrowing':True},
  'conditional_claims':['Under the original stable/disjoint/resident-root and exclusive execution preconditions, the unchanged frame helpers preserve original argument and result transport.',
     'All 64 frozen v2 coordinator function bodies and declarations are recovered byte-for-byte after reversing the export/import additions and removing the appended frame and initializer suffixes.',
    'For masked number 9, 10 or 11 the exact existing shared anonymous provider is selected; for 12 the existing shared brk provider is selected; all other numbers keep the ordinary route.',
    'The sole new pathname envelope includes heap candidates; actual ownership and page permission decisions remain with the matching original v2 planner and transfer.',
     'The source imports retain the original exact privileged ABI roles without changing the compiler/profile/allowlist/effect declarations; actual v2 provider bodies still require separate exact object and graph binding.',
     'All 70 functions from the reviewed four-export source are unchanged; only one stable initializer export and its single local call/return function are added.',
     'The complete reviewed five-export VM source is unchanged. The usercopy extension adds one stable export and local call/return wrapper; all 28 preceding function bodies and 35 external calls are unchanged.',
     'The original assembly passes the same three view roots in six registers and consumes the same u32 control result. The full-u64 syscall result remains in the original saved-frame field.',
     'The original anon_start caller has no v1 configuration gate. Its two shape checks, wrap counter, complete read/read/mutable borrowed roots, loan endings and full-u64 observation transport are compatible with the seeded owner envelope.',
     'A new exact contract-five caller to contract-three v2 provider binder remains required; original whole caller bytes and the new whole provider graph must be independently retained before any activation.'],
  'not_proved':['HIA compiler acceptance or machine correctness','native prelink and exact provider resolution','physical transaction and fault recovery',
    'kernel current-task/MM authority and locking','full caller and architectural stack','default runtime activation','general Linux syscall semantics'],
  'native_compiler_invocations':0,'subject_entries':0,'native_library_loads':0,'native_prelink_entries':0,'guest_runs':0,
  'privileged_execution':0,'runtime_qualified':False,'full_linux_acceptance':'HOLD'}
 outputs={vm_path:vm.encode(),uc_path:uc.encode(),
  'compatibility/disk-init-shared-vm-frame-abi.json':(json.dumps(vm_abi,indent=2,sort_keys=True)+'\n').encode(),
  'compatibility/disk-init-shared-usercopy-frame-abi.json':(json.dumps(uc_abi,indent=2,sort_keys=True)+'\n').encode(),
  'compatibility/disk-init-shared-frames-source-proof.json':(json.dumps(proof,indent=2,sort_keys=True)+'\n').encode()}
 return outputs,proof

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--source-root',type=Path,required=True)
 parser.add_argument('--output',type=Path);parser.add_argument('--check',action='store_true');args=parser.parse_args()
 require(args.check!=(args.output is not None),'choose --check or a fresh --output')
 root=args.source_root.resolve();inputs={}
 for name,pin in PINS.items():
  path=root/name;require(path.is_file() and not path.is_symlink(),'regular input '+name)
  b=path.read_bytes();require(identity(b)['git_blob']==pin,'exact frozen input '+name);inputs[name]=b
 outputs,proof=generate(inputs)
 if args.check:
  for name,b in outputs.items():require((root/name).read_bytes()==b,'complete generated file '+name)
  out=root
 else:
  out=args.output.resolve();require(not out.exists(),'fresh output directory')
  require(not root.is_relative_to(out),'output would overlap source input root')
  out.mkdir(parents=True)
  for name,b in outputs.items():
   p=out/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);require(p.read_bytes()==b,'written output changed')
 for name,b in inputs.items():require((root/name).read_bytes()==b,'input changed during authoring')
 result={'schema':'heptakernel.shared-frames-source-author-receipt.v4','status':'PASS','mode':'check' if args.check else 'author',
  'author':identity(Path(__file__).read_bytes()),'inputs':{n:identity(b) for n,b in inputs.items()},
  'outputs':{n:identity(b) for n,b in outputs.items()},'VM_counts':proof['VM_inventory']['counts'],
  'usercopy_counts':proof['usercopy_inventory']['counts'],'source_files_read_back_complete':True,
  'same_object_coordinator_functions':64,'VM_metadata_records':proof['VM_metadata_expectation']['records'],
  'VM_external_calls':proof['VM_metadata_expectation']['external_calls'],
  'usercopy_metadata_records':proof['usercopy_metadata_expectation']['records'],
  'usercopy_external_calls':proof['usercopy_metadata_expectation']['external_calls'],
   'prior_four_export_source_recovered_exactly':True,'stable_initializer_export':INIT_EXPORT,
   'old_anoncall_caller_source_compatible_without_modification':True,'new_v2_runtime_binder_required':True,
   'stable_usercopy_export':UC_STABLE_EXPORT,'original_assembly_usercopy_call_source_compatible':True,
  'native_compiler_invocations':0,'subject_entries':0,'runtime_activation':False}
 if not args.check:
  receipt_bytes=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
  receipt_path=out/'author-receipt.json';receipt_path.write_bytes(receipt_bytes)
  require(receipt_path.read_bytes()==receipt_bytes,'complete author receipt readback')
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
