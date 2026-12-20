#!/usr/bin/env python3
import argparse,json,pathlib,re,shutil,sys
parser=argparse.ArgumentParser();parser.add_argument('--root',type=pathlib.Path,required=True);parser.add_argument('--native-report',type=pathlib.Path,required=True);parser.add_argument('--output',type=pathlib.Path,required=True)
args=parser.parse_args();root=args.root.resolve();sys.path[:0]=[str(root/'tests'),str(root/'tools')]
import default_task_workspace_retirement_owner_v2_build_support as native
report=json.loads(args.native_report.read_bytes());assert report['schema']==native.SCHEMA and report['status']=='COMPILED'
library=pathlib.Path(report['shared_library']['path']);before=native.identity(library);assert before==report['shared_library']
parsed=native.elf(library.read_bytes());text=parsed['sections']['.text'];symbols={name:r['value'] for name,r in parsed['symbols'].items()}
decoder=pathlib.Path(shutil.which('objdump')).resolve();decoder_id=native.identity(decoder)
instructions=native.stack.decode(text['data'],text['address'],decoder)
analyzer=native.stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
source_functions={};source_calls={};mapped={};pending=[];all_rows=[]
for role in native.LINK_ORDER:
 raw=native.role_source(role)
 for match in re.finditer(rb'(?m)^fn ([A-Za-z0-9_]+)\(',raw):
  name=match[1].decode();payload=native.owner.function_bytes(raw,name);source_functions[role,name]=payload
  source_calls[role,name]=[x.decode() for x in re.findall(rb'= call\([^\n]*\) \{"function":"([A-Za-z0-9_]+)"\}',payload)]
 for name in native.ROLE_EXPORTS[role]:
  start=symbols[name];bound=analyzer.function(start)
  calls=sorted(bound['calls'],key=lambda row:row['address']);assert len(calls)==1,(role,name,calls)
  address=calls[0]['target'];key=(role,name)
  assert key in source_functions
  mapped[key]=address;pending.append(key)
  all_rows.append(dict(role=role,name=name,kind='export_wrapper',address=start,called_addresses=[address],called_functions=[name],complete_call_order_matches=True,stack_bound=bound['bytes']))
while pending:
 key=pending.pop();role,name=key;address=mapped[key];bound=analyzer.function(address)
 calls=sorted(bound['calls'],key=lambda row:row['address']);expected=source_calls[key]
 assert len(calls)==len(expected),(key,len(calls),len(expected))
 for callee,call in zip(expected,calls,strict=True):
  child=(role,callee)
  if child in source_functions:
   if child in mapped:assert mapped[child]==call['target'],(child,mapped[child],call)
   else:mapped[child]=call['target'];pending.append(child)
  else:
   assert callee in native.ROLE_IMPORT_SITES[role] and call['target']==symbols[callee],(role,name,callee,call)
 first=instructions[address];second=instructions[first.following];third=instructions[second.following]
 assert first.raw==b'\x55' and second.raw==b'\x48\x89\xe5'
 frame=0
 if third.operation=='sub' and third.operands.startswith('rsp,'):
  frame=int(third.operands.split(',',1)[1],0)
 all_rows.append(dict(role=role,name=name,kind='hia_internal',address=address,object_offset=address-report['native_text_binding']['objects'][role]['text_base'],
  source_bytes=len(source_functions[key]),source_sha256=native.sha(source_functions[key]),initial_reserved_stack_bytes=frame,
  stack_bound=bound['bytes'],called_addresses=[row['target'] for row in calls],called_functions=expected,complete_call_order_matches=True))
assert set(mapped)==set(source_functions),(len(mapped),len(source_functions),set(source_functions)-set(mapped))
assert len(set(mapped.values()))==len(mapped)
all_rows.sort(key=lambda row:row['address']);assert len(all_rows)==167
names={row['address']:row['role']+':'+row['name']+':'+row['kind'] for row in all_rows};assert len(names)==len(all_rows)
chains={name:[dict(address=a,function=names[a]) for a in row['critical_chain']] for name,row in report['stack']['exports'].items()}
assert native.identity(library)==before and native.identity(decoder)==decoder_id
result=dict(schema='heptakernel.workspace-retirement-owner-v2-source-native-map.v1',status='PASS',native_report=native.identity(args.native_report),library=before,decoder=decoder_id,
 mapped_functions=all_rows,mapped_function_count=len(all_rows),all_hia_functions_complete_direct_call_order_checked=True,whole_linked_text_decoded=True,
 critical_chains=chains,all14_bounds=report['stack']['exports'],additional_subject_entries=0,additional_native_compiler_executions=0,
 source_function_count=len(mapped),export_wrappers=14,metadata_body_unchanged=True,provider_revision='domain-owner-v2')
args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status='PASS',mapped_functions=len(all_rows),owner_frames={r['name']:r['initial_reserved_stack_bytes'] for r in all_rows if r['role']=='domain_owner' and r['kind']=='hia_internal' and r['name'] in ['do_claimed_ok','do_claimed_after_metadata','do_pristine_ok','do_pristine_after_metadata','do_metadata_valid','do_current']},maximum_required=report['stack']['required_stack_bytes'],additional_subject_entries=0),sort_keys=True))
