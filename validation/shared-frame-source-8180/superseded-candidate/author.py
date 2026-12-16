#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive inactive shared-VM frame consumers from complete frozen HIA sources.

This is source authoring and structural checking only. No compiler, generated
object, provider, native library, prelink entry or guest is invoked.
"""
from __future__ import annotations
import argparse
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
}
VM_EXPORT='native_disk_init_shared_vm_frame'
UC_EXPORT='native_disk_init_shared_usercopy_frame'
RENAME={
 'native_disk_init_usercopy_frame':UC_EXPORT,
 'native_disk_init_vm_frame':VM_EXPORT,
 'native_disk_init_usercopy_plan':'native_disk_init_shared_usercopy_plan',
}
OLD_PATH_BOUND='  route_v956:u64 = const() {"value":1073774592}\n'
NEW_PATH_BOUND='  route_v956:u64 = const() {"value":1074036736}\n'
HELPERS=['vf_adapter','vf_read_req','vf_read_frame','vf_write_word','vf_adapter_apply']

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

def generate(inputs):
 text={n:b.decode('ascii') for n,b in inputs.items() if n.endswith('.hepta')}
 original_vm=text['src/disk_init_vm_frame.hepta'];original_uc=text['src/disk_init_usercopy_frame.hepta']
 vm_functions=functions(original_vm);uc_functions=functions(original_uc)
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
 frame=once(frame,'fn native_disk_init_vm_frame(','fn '+VM_EXPORT+'(')
 header=('hia-asm.v1 hepta.hia.program.vmviews.v1 selfhost_elf\nexports('+VM_EXPORT+')\n'
         'import native_vfs_frame_bridge(mutbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n'
         'import native_disk_init_shared_anon_syscall(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)\n'
         'import native_disk_init_brk_syscall(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)\n')
 vm=header+''.join(vm_functions[n] for n in HELPERS[:-1])+frame+vm_functions[HELPERS[-1]]
 # The reverse transform checks every original route byte, not selected lines.
 inverse=once(frame,'fn '+VM_EXPORT+'(','fn native_disk_init_vm_frame(')
 inverse=once(inverse,dispatch+anon+brk,old_execute);inverse=once(inverse,new_number,old_number)
 require(inverse==vm_functions['native_disk_init_vm_frame'],'complete original VM route inverse equality')
 uc=original_uc
 rename_counts={}
 for old,new in RENAME.items():
  rename_counts[old]=len(re.findall(r'\b'+re.escape(old)+r'\b',uc))
  require(rename_counts[old]>0,'missing original usercopy symbol')
  uc=re.sub(r'\b'+re.escape(old)+r'\b',new,uc)
 require(rename_counts=={'native_disk_init_usercopy_frame':2,'native_disk_init_vm_frame':2,'native_disk_init_usercopy_plan':6},'exact symbol occurrence counts')
 uc=once(uc,OLD_PATH_BOUND,NEW_PATH_BOUND)
 inverse_uc=once(uc,NEW_PATH_BOUND,OLD_PATH_BOUND)
 for old,new in reversed(list(RENAME.items())):inverse_uc=re.sub(r'\b'+re.escape(new)+r'\b',old,inverse_uc)
 require(inverse_uc==original_uc,'complete original usercopy inverse equality')
 require(uc.count('{"function":"native_disk_init_usercopy"}')==5,'five unchanged typed transfer calls')
 plan_abi=json.loads(inputs['compatibility/disk-init-shared-usercopy-plan-abi.json'])
 transfer_abi=json.loads(inputs['compatibility/disk-init-shared-usercopy-transfer-abi.json'])
 require(plan_abi['root_bytes']==[64,65600,192] and transfer_abi['root_bytes']==[192,65600,4096],'compatible original v2 provider roots')
 require(plan_abi['request']['version']==1 and plan_abi['plan']['version']==transfer_abi['plan_version']==2,'v1 request/v2 plan contract')
 require(plan_abi['plan']['header_fields'][5:]==['permitted_prefix','segment_count','global_mapping_epoch'],'retained prefix/count offsets')
 require(plan_abi['heap_window']==[1073774592,1074036736] and transfer_abi['linked_export']=='native_disk_init_usercopy','actual heap boundary and linked transfer alias')
 vm_stats=inventory(vm);uc_stats=inventory(uc)
 coordinator=functions(text['src/disk_init_shared_vm_coordinator.hepta'])
 require(all(n in coordinator for n in ('native_disk_init_shared_anon_syscall','native_disk_init_brk_syscall')),'actual coordinator exports')
 require(set(vm_stats['import_signatures'])=={'native_vfs_frame_bridge','native_disk_init_shared_anon_syscall','native_disk_init_brk_syscall'},'exact new VM graph boundary')
 frozen_helpers={n:identity(vm_functions[n].encode()) for n in HELPERS}
 dependency_ids={n:identity(b) for n,b in sorted(inputs.items())}
 vm_path='src/disk_init_shared_vm_frame.hepta';uc_path='src/disk_init_shared_usercopy_frame.hepta'
 vm_abi=copy.deepcopy(json.loads(inputs['compatibility/disk-init-vm-frame-abi.json']))
 vm_abi.update(schema='heptakernel.disk-init-shared-vm-frame-abi.v1',source=vm_path,
   source_sha256=identity(vm.encode())['sha256'],export=VM_EXPORT,vm_numbers=[9,10,11,12],
   coordinator_internal_same_object=False,new_privileged_imports=True,
   route_body_sha256=identity(frame.encode())['sha256'],runtime_qualified=False,
   coordinator={'source':'src/disk_init_shared_vm_coordinator.hepta',
    'git_blob':PINS['src/disk_init_shared_vm_coordinator.hepta'],
    'source_sha256':dependency_ids['src/disk_init_shared_vm_coordinator.hepta']['sha256'],
    'imports':['native_disk_init_shared_anon_syscall','native_disk_init_brk_syscall'],
    'bodies_copied_into_frame':False,'complete_provider_binding_required_before_activation':True},
   brk_route={'number':12,'request_bytes_are_raw_saved_RDI':True,'full_u64_result_preserved':True,
    'provider_is_existing_bounded_shared_coordinator':True,'new_linux_admission_components_composed':False,
    'getrlimit_setrlimit_or_authenticated_lock_facts_implemented':False},
   source_qualification={'structural_calls_and_CFG_checked':True,'native_compiler_invocations':0,
    'subject_entries':0,'native_prelink_qualified':False,'full_caller_stack_qualified':False},
   actual_current_task_resolver=False,kernel_owned_MM_pin=False,default_runtime_activation=False)
 vm_abi['limits'] += ['Requires the complete initialized v2 ownership producer and matching usercopy consumers.',
  'The process32 stop gate is retained; it is not the new init-owner or a current-task authentication mechanism.',
  'Syscall 12 dispatches existing bounded brk preparation; Linux data-limit, mmap and locking admission remain to be composed.',
  'Default runtime wiring and every existing v1 module remain unchanged.']
 uc_abi=copy.deepcopy(json.loads(inputs['compatibility/disk-init-usercopy-frame-abi.json']))
 old_wrapper=uc_abi.pop('wrapper_sha256',None)
 uc_abi.update(schema='heptakernel.disk-init-shared-usercopy-frame-abi.v1',source=uc_path,
   source_sha256=identity(uc.encode())['sha256'],export=UC_EXPORT,
   legacy_and_other_syscall_provider=VM_EXPORT,runtime_qualified=False,native_prelink_gate=False,
   source_derivation={'complete_inverse_equals_original':True,'original_git_blob':PINS['src/disk_init_usercopy_frame.hepta'],
     'symbol_map':RENAME,'symbol_occurrences':rename_counts,'one_pathname_upper_bound_change':[1073774592,1074036736],
     'original_wrapper_sha256_for_provenance_only':old_wrapper},
   shared_provider_binding={
     'native_disk_init_shared_vm_frame':{'source':vm_path,'source_sha256':identity(vm.encode())['sha256']},
     'native_disk_init_shared_usercopy_plan':{'source':'src/disk_init_shared_usercopy_plan.hepta',
         'git_blob':PINS['src/disk_init_shared_usercopy_plan.hepta'],'ABI_git_blob':PINS['compatibility/disk-init-shared-usercopy-plan-abi.json']},
     'native_disk_init_usercopy':{'source':'src/disk_init_shared_usercopy_transfer.hepta',
         'git_blob':PINS['src/disk_init_shared_usercopy_transfer.hepta'],'ABI_git_blob':PINS['compatibility/disk-init-shared-usercopy-transfer-abi.json'],
         'native_symbol':'f0','required_linked_alias':'native_disk_init_usercopy','plan_version':2,
         'v1_transfer_must_not_resolve_this_import':True,'no_new_shared_transfer_symbol_invented':True}},
   default_runtime_activation=False,source_compiler_qualified=False,full_caller_stack_qualified=False)
 uc_abi['pathname_input']['owned_start_windows']=[[1073741824,1074036736],[1075838976,1076101120]]
 uc_abi['limits']=[s.replace('unchanged VM frame owner','shared VM frame owner') for s in uc_abi['limits']]
 uc_abi['limits'] += ['The expanded pathname window is only a candidate routing envelope; the v2 planner still verifies actual page ownership, holes and permissions.',
  'The unchanged transfer import name must resolve uniquely to the frozen v2 provider; a v1 object with the same name is incompatible.',
  'No source-copy transformation establishes runtime task/MM identity or permits default activation.']
 proof={'schema':'heptakernel.shared-frames-conditional-source-derivation.v1','status':'SOURCE_DERIVATION_AND_STRUCTURAL_CHECK_PASS',
  'dependencies':dependency_ids,'source_bindings':{vm_path:identity(vm.encode()),uc_path:identity(uc.encode())},
  'unchanged_VM_helpers':frozen_helpers,'original_VM_route_fully_recovered_by_inverse':True,
  'original_usercopy_fully_recovered_by_inverse':True,'usercopy_symbol_occurrences':rename_counts,
  'usercopy_pathname_upper_bound_changes':1,'retained_transfer_import_calls':5,
  'VM_inventory':vm_stats,'usercopy_inventory':uc_stats,
  'source_argument_flow':{'syscall_number':'low 32 bits of raw frame offset 112, captured as before at saved offset 79136',
   'arguments_saved_offsets':[79160,79168,79176,79200,79184,79192],
   'coordinator_request_offsets':[400,408,416,424,432,440],
   'process32_offset':79280,'capture_before_provider':True,'one_selected_coordinator_call_on_VM_dispatch':True,
   'all_range_loans_ended_before_result_publication':True,'full_u64_coordinator_result_written_without_narrowing':True},
  'conditional_claims':['Under the original stable/disjoint/resident-root and exclusive execution preconditions, the unchanged frame helpers preserve original argument and result transport.',
    'For masked number 9, 10 or 11 the exact existing shared anonymous provider is selected; for 12 the existing shared brk provider is selected; all other numbers keep the ordinary route.',
    'The sole new pathname envelope includes heap candidates; actual ownership and page permission decisions remain with the matching original v2 planner and transfer.'],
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
 result={'schema':'heptakernel.shared-frames-source-author-receipt.v1','status':'PASS','mode':'check' if args.check else 'author',
  'author':identity(Path(__file__).read_bytes()),'inputs':{n:identity(b) for n,b in inputs.items()},
  'outputs':{n:identity(b) for n,b in outputs.items()},'VM_counts':proof['VM_inventory']['counts'],
  'usercopy_counts':proof['usercopy_inventory']['counts'],'source_files_read_back_complete':True,
  'native_compiler_invocations':0,'subject_entries':0,'runtime_activation':False}
 if not args.check:
  receipt_bytes=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
  receipt_path=out/'author-receipt.json';receipt_path.write_bytes(receipt_bytes)
  require(receipt_path.read_bytes()==receipt_bytes,'complete author receipt readback')
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
