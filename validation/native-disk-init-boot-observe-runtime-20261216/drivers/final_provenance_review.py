from pathlib import Path
import ast,collections,hashlib,json,sys
payload=json.load(sys.stdin)
BASE=Path('/home/qian-qi/heptakernel-284970-build');ROOT=BASE/'work97'
sha=lambda b:hashlib.sha256(b).hexdigest()
def identity(p):
 p=Path(p).resolve();raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=sha(raw))
old_path=BASE/'boot-observe97-audit/native/report.json'
final_path=BASE/'boot-observe97-audit/native-final/report.json'
host_path=BASE/'boot-observe97-audit/host-final/report.json'
old_raw=old_path.read_bytes();final_raw=final_path.read_bytes();host_raw=host_path.read_bytes()
assert sha(old_raw)=='c417698f9df56b6f59f9842598e0152a1ca74be1cfa267db78a6d54bf3e16ba1'
assert sha(final_raw)=='db6cfe1a5f0c2a3ab01b9363cfc0580d77765157a6f65c72488d268070697e79'
assert sha(host_raw)=='a0b807bde2dbc9644fbce6c00f15c6ef66237e09346974703665dcc0a649bbb4'
old=json.loads(old_raw);final=json.loads(final_raw);host=json.loads(host_raw)
assert host['status']=='PASS' and old['status']==final['status']=='COMPILED'
assert host['native_report']==identity(final_path)
fixture=json.loads((BASE/'runtime-audit97/inputs/structural-built97.json').read_bytes())
assert fixture['boot_observe']==old and fixture['boot_observe_report']==identity(old_path)
raw0=Path(old['caller']['path']).read_bytes();raw1=Path(final['caller']['path']).read_bytes()
assert raw0==raw1 and len(raw0)==4680
assert sha(raw0)==old['caller']['object_sha256']==final['caller']['object_sha256']=='f4fb0423397606aaa8e0e039dc90ea0c31b80c6d075519d4e125562e00c45b03'
for key in ('source','abi'):
 assert Path(old['binding'][key]['path']).read_bytes()==Path(final['binding'][key]['path']).read_bytes()
 assert old['binding'][key]['sha256']==final['binding'][key]['sha256']
assert old['binding']['contract']==final['binding']['contract']
for key in ('abi','compiler_sha256','source_sha256','text_bytes','text_sha256'):
 assert old['caller'][key]==final['caller'][key]
assert host['total_native_normal_returns']==901 and host['total_guarded_normal_returns']==831
assert host['total_native_function_entries']==903==901+host['deliberate_memory_faults']
assert host['protected_original_calls']==70 and host['compiled_protected_fault_entries']==2
assert host['compiled_normal_return_calls']==29 and host['compiled_source_variants']==31
source_receipts=[]
for item in payload['sources']:
 row=identity(ROOT/item['path']);assert row['sha256']==item['sha256'];source_receipts.append(row)
workflow_results={};trees={};targets={}
for name,item in payload['workflows'].items():
 text=item['content'];lines=text.splitlines()
 a=next(i for i,line in enumerate(lines) if "<<'PYCODE'" in line)
 b=next(i for i,line in enumerate(lines[a+1:],a+1) if line.strip()=='PYCODE')
 source='\n'.join(line[10:] if line.startswith('          ') else line for line in lines[a+1:b])
 tree=ast.parse(source);compile(tree,name,'exec');trees[name]=tree
 start=next(i for i,line in enumerate(lines) if 'name: Qualify actual boot memory admission and the standalone disk runtime' in line)
 command=next(line.strip() for line in lines[start+1:] if line.strip().startswith('make '))
 targets[name]=[word for word in command.split()[1:] if word!='\\']
 workflow_results[name]=dict(blob=item['blob'],bytes=len(text.encode()),sha256=sha(text.encode()),
  receipt_ast_assertions=sum(isinstance(node,ast.Assert) for node in ast.walk(tree)),
  receipt_python_syntax_passed=True,targets=targets[name],target_count=len(targets[name]))
assert targets['runtime97'][:2]==['test-native-disk-init-boot-observe','test-disk-init-boot-observe-binding']
assert targets['runtime97'][2:]==targets['runtime96']
assert len(targets['runtime97'])==len(set(targets['runtime97']))==96
before=collections.Counter(ast.dump(node,include_attributes=False) for node in ast.walk(trees['runtime96']) if isinstance(node,ast.Assert))
after=collections.Counter(ast.dump(node,include_attributes=False) for node in ast.walk(trees['runtime97']) if isinstance(node,ast.Assert))
report=dict(schema='heptakernel.boot-observe97-final-provenance-and-workflow-review.v1',status='PASS',
 unit_original_component=identity(old_path),final_component=identity(final_path),final_host=identity(host_path),
 original_unit_fixture_unchanged=True,raw_original_object_bytes_identical=True,raw_object_bytes=len(raw0),
 raw_object_sha256=sha(raw0),original_source_and_abi_bytes_identical=True,caller_abi_and_compiler_unchanged=True,
 final_host_counts={key:host[key] for key in ('total_guarded_normal_returns','protected_original_calls',
  'compiled_normal_return_calls','compiled_source_variants','deliberate_memory_faults',
  'total_native_normal_returns','total_native_function_entries')},
 source_identities_rechecked_after_unit=source_receipts,
 workflow=workflow_results,all94_previous_targets_preserved_in_order=True,
 unchanged_receipt_ast_assertions=sum((before&after).values()),
 changed_or_removed_receipt_ast_assertions=sum((before-after).values()),
 added_or_changed_receipt_ast_assertions=sum((after-before).values()),
 workflow_receipt_assertions_executed=False,full_source_native_build_executed=False,
 full_runtime_gate_executed=False,new_native_executions=0,new_guest_executions=0)
out=BASE/'runtime-audit97/final-provenance-review.json';assert not out.exists()
out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status='PASS',receipt=identity(out),workflow_target_count=96,
 runtime97_receipt_ast_assertions=workflow_results['runtime97']['receipt_ast_assertions'],
 unchanged_receipt_ast_assertions=report['unchanged_receipt_ast_assertions'],
 changed_or_removed_receipt_ast_assertions=report['changed_or_removed_receipt_ast_assertions'],
 old_and_final_component_object_bytes_identical=True),sort_keys=True))
