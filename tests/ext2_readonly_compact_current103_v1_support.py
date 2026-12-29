#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate current103 static candidate with one ordinary ext2 parser replacement."""
from __future__ import annotations
import argparse,hashlib,json,os,struct,subprocess,sys,types
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_path_stat_root_current_support as prior
import ext2_vfs_disk_exec_build_support as disk_exec
import test_ext2_readonly as ordinary
import author_ext2_readonly_compact_v1 as author
from hia_link_views_support import abi_records
from hia_object_snapshot import sealed_objects,verify_originals
BASELINE_SHA='7de5ae824171fd377e973f57e2962561297665d2833e06f1f3da1b139b13efd9'
QUALIFIED_SHA='8d8a838e7113cf78124265b81f2ed693700d063d7e15a8ce86b31b96b9d9f279'
CANDIDATE_SHA='385ea078d841e639863fd028d615821f1e7f55d3427480a44ce78bc60b34d764'
EXPORT='native_disk_exec_parser';SLOT=27;COUNT=103
SCHEMA='heptakernel.ext2-readonly-compact-current103-static.v1'
SOURCE=ROOT/'src/ext2_readonly_compact_v1.hepta'
ABI=ROOT/'compatibility/ext2-readonly-compact-current103-v1-abi.json'
OWN=(Path(__file__).resolve(),ABI,ROOT/'tools/ext2_readonly_compact_current103_v1.mk',
 ROOT/'docs/ext2-readonly-compact-current103-v1.md')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):
 Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def read_receipt(row):
 raw=Path(row['path']).read_bytes()
 assert len(raw)==row['bytes'] and sha(raw)==row['sha256'],row['path']
 return raw
def load_inputs(baseline_path,qualified_path):
 assert json.loads(ABI.read_bytes())==json.loads("{\"schema\":\"heptakernel.ext2-readonly-compact-current103-abi.v1\",\"baseline_report_sha256\":\"7de5ae824171fd377e973f57e2962561297665d2833e06f1f3da1b139b13efd9\",\"ordinary_report_sha256\":\"8d8a838e7113cf78124265b81f2ed693700d063d7e15a8ce86b31b96b9d9f279\",\"candidate_source\":\"src/ext2_readonly_compact_v1.hepta\",\"candidate_source_sha256\":\"385ea078d841e639863fd028d615821f1e7f55d3427480a44ce78bc60b34d764\",\"changed_native_index\":27,\"native_object_count\":103,\"retained_native_object_count\":102,\"export\":\"native_disk_exec_parser\",\"parameters\":[\"readbuf\",\"readbuf\",\"mutbuf\"],\"register_words\":6,\"external_imports\":0,\"original_body_preserving\":false,\"compact_body_preserving_public_rename\":true,\"original_18_helper_suffix_preserved\":true,\"ordinary_machine_text_must_match_qualified_component\":true,\"original_103_gate_required\":true,\"original_full_stack_checkers_unchanged\":true,\"stack_capacity_and_margin_policy_unchanged\":true,\"all_observer_bytes_and_relocations_required\":true,\"all_174_native_relocations_required\":true,\"all_profile_metadata_bytes_unchanged\":true,\"compiler_calls\":4,\"native_owner_calls\":0,\"guest_executions\":0,\"default_runtime_adopted\":false,\"full_linux_acceptance\":\"HOLD\"}")
 before=identity(baseline_path);assert before['sha256']==BASELINE_SHA
 qualified_identity=identity(qualified_path);assert qualified_identity['sha256']==QUALIFIED_SHA
 baseline=json.loads(read_receipt(before));qualified=json.loads(read_receipt(qualified_identity))
 assert baseline['status']=='LINKED' and baseline['linked_object_count']==COUNT
 assert qualified['status']=='PASS' and qualified['paired_records']==469 and qualified['actual_native_calls']==952
 assert qualified['guest_calls']==0 and qualified['default_runtime_adopted'] is False
 raw=SOURCE.read_bytes();original=author.ORIGINAL.read_bytes()
 assert sha(raw)==CANDIDATE_SHA and raw==author.generate(original)
 assert author.restore(raw,original)==original
 assert raw==(Path(qualified['output'])/'native/candidate/compiler-input.hepta').read_bytes()
 assert len(baseline['inventory']['object_paths'])==len(baseline['inventory']['object_sha256'])==COUNT
 assert baseline['executable_binding']['images'][0]['native'][SLOT]['exports'].keys()=={EXPORT}
 for row in qualified['artifacts']:
  path=Path(qualified['output'])/row['path'];content=path.read_bytes()
  assert len(content)==row['bytes'] and sha(content)==row['sha256']
 for name,row in qualified['sources'].items():
  assert identity(ROOT/name)==dict(path=str((ROOT/name).resolve()),**row)
 return baseline,qualified,dict(baseline=before,ordinary_qualification=qualified_identity)
def original_gate(baseline_path,output):
 command=[sys.executable,'-I','-S','-B',str(Path(prior.__file__).resolve()),
  '--verify-only',str(Path(baseline_path).resolve())]
 environment={'PATH':os.defpath,'TMPDIR':os.environ.get('TMPDIR',str(output))}
 run=subprocess.run(command,capture_output=True,env=environment,timeout=1800)
 (output/'original103-verify.stdout').write_bytes(run.stdout)
 (output/'original103-verify.stderr').write_bytes(run.stderr)
 receipt=dict(argv=command,environment=environment,exit=run.returncode,timeout_seconds=1800,
  stdout=identity(output/'original103-verify.stdout'),stderr=identity(output/'original103-verify.stderr'),
  original_entry_unmodified=True,compiler_calls=0,native_owner_calls=0,guest_calls=0)
 write_json(output/'original103-verify.json',receipt)
 assert run.returncode==0,run.stderr.decode(errors='replace')
 observed=json.loads(run.stdout);assert observed['status']=='VERIFIED' and observed['linked_object_count']==103
 assert observed['guest_executions']==0 and observed['report']['sha256']==BASELINE_SHA
 return receipt
def source_manifest(baseline,qualified):
 result=dict(baseline['source_inputs'])
 for name,row in qualified['sources'].items():
  value=dict(path=str((ROOT/name).resolve()),**row)
  assert name not in result or result[name]==value
  result[name]=value
 for path in (*OWN,Path(disk_exec.__file__).resolve(),Path(ordinary.__file__).resolve()):
  name=str(path.relative_to(ROOT));value=identity(path)
  assert name not in result or result[name]==value;result[name]=value
 for name,row in result.items():assert (ROOT/name).read_bytes()==read_receipt(row)
 return dict(sorted(result.items()))
def compile_parser(output,compiler_dir,baseline,qualified):
 output.mkdir();receipts={};objects={}
 for kind,source in [('original',author.ORIGINAL.read_bytes()),('candidate',SOURCE.read_bytes())]:
  adapted=disk_exec.adapted_source('parser',source)
  path=output/(kind+'-adapted.hepta');path.write_bytes(adapted)
  globals_copy=dict(ordinary.native_build.__globals__);globals_copy['SOURCE']=path
  builder=types.FunctionType(ordinary.native_build.__code__,globals_copy,
   ordinary.native_build.__name__,ordinary.native_build.__defaults__,ordinary.native_build.__closure__)
  assert builder.__code__ is ordinary.native_build.__code__
  shared,receipt=builder(output/kind,compiler_dir)
  objects[kind]=output/kind/'native-0.o';receipts[kind]=receipt
  qualified_object=Path(qualified['output'])/'native'/kind/'native-0.o'
  assert prior.current.object_elf(objects[kind].read_bytes())['sections']['.text']['data']==prior.current.object_elf(qualified_object.read_bytes())['sections']['.text']['data']
 original=Path(baseline['inventory']['object_paths'][SLOT]).read_bytes()
 assert objects['original'].read_bytes()==original
 assert sha(original)==baseline['inventory']['object_sha256'][SLOT]=='b48750976701efae68bd40caafbd8286a85cea03567b3abfd2c2532e823dd290'
 records=abi_records(objects['original']);assert records==abi_records(objects['candidate'])
 assert len(records)==1 and records[0]['name']==EXPORT and records[0]['parameters']==[6,6,7] and records[0]['register_words']==6
 old=prior.current.object_elf(original);new=prior.current.object_elf(objects['candidate'].read_bytes())
 assert old['sections']['.rela.text']['size']==new['sections']['.rela.text']['size']==0
 for name in old['sections']:
  if name.startswith('.hia.'):assert old['sections'][name]['data']==new['sections'][name]['data']
 result=dict(builds=receipts,objects={k:identity(v) for k,v in objects.items()},public_abi=records,
  compiler_calls=4,ordinary_owner_calls=0,original_parser_exact_rebuild=True,
  qualified_original_and_candidate_machine_text_equal=True,adapter_preserves_compact_body=True,
  original_parser_body_preserved=False,original_helper_source_suffix_preserved=True)
 write_json(output/'report.json',result)
 return objects['candidate'],result

def native_binding(baseline,inventory,linked,image):
 old_rows=baseline['executable_binding']['images'][0]['native'];observed=[]
 assert old_rows==baseline['executable_binding']['images'][1]['native']
 for path in (linked,image):
  final=prior.current.image_elf(Path(path).read_bytes());loaded=final['sections']['.text'];rows=[]
  assert loaded['type']==1 and loaded['flags']&7==6
  for index,(name,digest) in enumerate(zip(inventory['object_paths'],inventory['object_sha256'],strict=True)):
   raw=Path(name).read_bytes();assert sha(raw)==digest
   obj=prior.current.object_elf(raw);text=obj['sections']['.text']
   exports={n:r for n,r in obj['symbols'].items() if r['info']==18 and r['section']==text['index']}
   assert set(exports)==set(old_rows[index]['exports'])
   for symbol,row in exports.items():
    target=final['symbols'][symbol]
    assert target['section']==loaded['index'] and all(target[k]==row[k] for k in ('info','other','size'))
    assert loaded['address']<=target['value']<target['value']+target['size']<=loaded['address']+loaded['size']
   bases={final['symbols'][n]['value']-r['value'] for n,r in exports.items()}
   assert len(bases)==1;base=bases.pop()
   assert base%text['alignment']==0
   expected=bytearray(text['data']);relocations=[];touched=set()
   relocation=obj['sections'].get('.rela.text')
   if relocation is None:
    assert not old_rows[index]['relocations']
    relocation=dict(stride=24,size=0,data=b'')
   assert relocation['stride']==24 and relocation['size']%24==0
   assert all(not row['size'] or n=='.rela.text' for n,row in obj['sections'].items() if row['type'] in (4,9))
   for at in range(0,relocation['size'],24):
    offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
    assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(expected)
    assert expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
    cells=set(range(offset,offset+4));assert not cells&touched;touched|=cells
    symbol=obj['records'][info>>32]['name'];target=final['symbols'][symbol]
    assert target['section']==loaded['index'] and target['info']==18 and target['other']==0
    displacement=target['value']+addend-base-offset;assert -(1<<31)<=displacement<1<<31
    struct.pack_into('<i',expected,offset,displacement)
    relocations.append(dict(offset=offset,target=symbol,address=target['value'],displacement=displacement))
   assert [(r['offset'],r['target']) for r in relocations]==[(r['offset'],r['target']) for r in old_rows[index]['relocations']]
   assert prior.current.disk.block.section_bytes_at(final,base,len(expected))==expected
   rows.append(dict(path=name,object_sha256=digest,text_base=base,text_bytes=len(expected),
    original_text_sha256=sha(text['data']),loaded_text_sha256=sha(expected),
    exports={n:final['symbols'][n]['value'] for n in exports},relocations=relocations))
   assert Path(name).read_bytes()==raw
  assert len(rows)==103 and sum(len(row['relocations']) for row in rows)==174
  spans=prior.native_ranges(rows,final,inventory)
  metadata=prior.metadata_binding(inventory,final)
  old_image=prior.current.image_elf(read_receipt(baseline['linked' if final['bits']==64 else 'image']))
  for name,section in final['sections'].items():
   if name.startswith('.hia.'):assert section['data']==old_image['sections'][name]['data']
  assert {n for n in final['sections'] if n.startswith('.hia.')}=={n for n in old_image['sections'] if n.startswith('.hia.')}
  observed.append(dict(bits=final['bits'],native=rows,intervals=spans,metadata=metadata))
 assert [x['bits'] for x in observed]==[64,32]
 assert all(observed[0][k]==observed[1][k] for k in ('native','intervals','metadata'))
 return dict(images=[dict(bits=row['bits'],native=row['native']) for row in observed],
  complete_text_intervals=observed[0]['intervals'],complete_metadata=observed[0]['metadata'],
  total_native_object_count=103,retained_object_count=102,replaced_object_index=27,
  complete_native_bytes_and_all_174_relocations_bound=True,
  original_native_order_preserved=True,all_profile_metadata_bytes_unchanged=True,
  original_103_graph_claimed_unchanged=False,default_runtime_adopted=False,
  unified_mixed_profile_gate_claimed=False,runtime_qualified=False,guest_executions=0,full_linux_acceptance='HOLD')
def immutable_objects(baseline,inventory,replacement):
 assert len(inventory['object_paths'])==len(inventory['object_sha256'])==103
 rows=[]
 for i,(old,new,wanted) in enumerate(zip(baseline['inventory']['object_paths'],inventory['object_paths'],inventory['object_sha256'],strict=True)):
  original=Path(old).read_bytes();candidate=Path(new).read_bytes()
  assert sha(original)==baseline['inventory']['object_sha256'][i] and sha(candidate)==wanted
  if i==27:assert candidate==read_receipt(replacement)
  else:assert candidate==original
  rows.append(dict(index=i,original=identity(old),candidate=identity(new),equal_bytes=candidate==original))
 assert [r['index'] for r in rows if not r['equal_bytes']]==[27]
 return rows
def snapshot_sources(output,sources):
 for name,row in sources.items():
  raw=read_receipt(row);path=output/'inputs/source'/name
  path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
def build(output,baseline_path,qualified_path,compiler_dir):
 output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status='FAIL',output=str(output),commands=[],
  compiler_calls=0,ordinary_owner_calls=0,guest_executions=0,default_runtime_adopted=False,
  physical_publication_executions=0,original_runtime_modified=False,full_linux_acceptance='HOLD')
 try:
  baseline,qualified,inputs=load_inputs(baseline_path,qualified_path)
  report['inputs']=inputs
  report['original_gate']=original_gate(baseline_path,output)
  sources=source_manifest(baseline,qualified);report['source_inputs']=sources;snapshot_sources(output,sources)
  for key,row in inputs.items():
   path=output/'inputs'/(key+'.json');path.write_bytes(read_receipt(row))
  parser,compiled=compile_parser(output/'parser',compiler_dir,baseline,qualified)
  report['parser']=compiled;report['compiler_calls']=4
  directory=output/'objects';directory.mkdir()
  paths=[];digests=[]
  for i,path in enumerate(baseline['inventory']['object_paths']):
   raw=parser.read_bytes() if i==SLOT else Path(path).read_bytes()
   new=directory/(str(i).zfill(3)+'.o');new.write_bytes(raw);paths.append(str(new));digests.append(sha(raw))
  inventory=dict(object_paths=paths,object_sha256=digests);report['inventory']=inventory
  report['object_comparison']=immutable_objects(baseline,inventory,compiled['objects']['candidate'])
  observer=output/'observer.o';observer.write_bytes(read_receipt(baseline['observer']))
  report['observer']=identity(observer)
  report['observer_providers']=prior.observer_provider_bindings(inventory,observer.read_bytes())
  tools=baseline['tools']
  for row in tools.values():read_receipt(row)
  report['tools']=tools
  linked,image,script=output/'candidate.elf',output/'candidate32.elf',output/'resolved-linker.ld'
  with sealed_objects(paths,digests) as native:
   metadata_fds={name:native['descriptors'][101+i] for i,name in enumerate(prior.ORDER)}
   script.write_bytes(prior.author.linker_bytes(metadata_fds));report['linker']=identity(script)
   with sealed_objects([observer,script],[report['observer']['sha256'],report['linker']['sha256']]) as host:
    sealing=dict(native_descriptors=list(native['descriptors']),host_descriptors=list(host['descriptors']),
     metadata_descriptors=metadata_fds,native_seals=native['seals'],observer_seals=host['seals'],
     linker_seals=host['seals'],object_sha256=native['sha256'])
    report['sealed_inputs']=sealing
    report['descriptor_binding']=prior.descriptor_binding(sealing,inventory,script.read_bytes())
    prior.link._run(output,'link',[tools['ld']['path'],'-nostdlib','-z','noexecstack','-z',
     'max-page-size=0x1000','-T',host['paths'][1],'-o',linked,host['paths'][0],*native['paths']],
     report['commands'],pass_fds=native['descriptors']+host['descriptors'])
    verify_originals([observer,script],host['payloads'])
   verify_originals(paths,native['payloads'])
  assert not prior.link._run(output,'undefined',[tools['nm']['path'],'-u',linked],report['commands']).strip()
  prior.link._run(output,'convert',[tools['objcopy']['path'],'-O','elf32-i386',linked,image],report['commands'])
  report.update(linked=identity(linked),image=identity(image))
  report['executable_binding']=native_binding(baseline,inventory,linked,image)
  original,selection,successor=[json.loads(read_receipt(baseline['inputs'][k])) for k in ('original','selection','successor')]
  report['provider_binding']=prior.provider_binding(original,selection,successor,inventory)
  report['observer_linked_calls']=prior.observer_linked_calls(observer.read_bytes(),linked,image)
  report['static_proofs']=prior.static_proofs(report)
  report['original_static_proofs']=baseline['static_proofs']
  report['source_inputs_after']=source_manifest(baseline,qualified)
  assert report['source_inputs_after']==sources
  report['object_comparison_after']=immutable_objects(baseline,inventory,compiled['objects']['candidate'])
  assert report['object_comparison_after']==report['object_comparison']
  report.update(status='LINKED_STATIC',linked_native_objects=103,retained_native_objects=102,
   changed_native_indices=[27],assembler_calls=0,original_complete_static_gate_retained=True,
   observer_object_exact_copy=True,complete_boot_stack_recomputed=True)
 except Exception as error:
  report['error']=repr(error);raise
 finally:write_json(output/'report.json',report)
 print(json.dumps({'status':report['status'],'report':identity(output/'report.json'),
  'new_boot_stack':report['static_proofs']['boot_stack']['required_stack_bytes'],
  'original_boot_stack':baseline['static_proofs']['boot_stack']['required_stack_bytes'],
  'guest_executions':0},sort_keys=True))
 return report

def verify_compilation(report,baseline,qualified):
 compiled=report['parser'];assert compiled['compiler_calls']==4 and compiled['ordinary_owner_calls']==0
 for kind in ('original','candidate'):
  receipt=compiled['builds'][kind];path=Path(compiled['objects'][kind]['path'])
  raw=read_receipt(compiled['objects'][kind]);directory=path.parent
  source=author.ORIGINAL.read_bytes() if kind=='original' else SOURCE.read_bytes()
  adapted=disk_exec.adapted_source('parser',source)
  assert (directory/'compiler-input.hepta').read_bytes()==adapted
  assert (directory.parent/(kind+'-adapted.hepta')).read_bytes()==adapted
  assert raw==(directory/'native-1.o').read_bytes() and sha(raw)==receipt['object_sha256']
  assert receipt['identical_compiles']==receipt['empty_path_compiles']==2
  assert receipt['no_undefined_symbols'] is True and receipt['linked_text_unchanged'] is True
  assert ordinary.bootstrap.validate_compiler(Path(receipt['compiler']['directory']))==receipt['compiler']
  text=prior.current.object_elf(raw)['sections']['.text']['data']
  shared=(directory/'ext2_readonly.so').read_bytes()
  assert sha(shared)==receipt['shared_sha256']
  assert text==prior.current.object_elf(shared)['sections']['.text']['data']
  assert text==(directory/'object.text').read_bytes()==(directory/'shared.text').read_bytes()
  assert sha(text)==receipt['text_sha256'] and len(text)==receipt['text_bytes']
  assert text==prior.current.object_elf((Path(qualified['output'])/'native'/kind/'native-0.o').read_bytes())['sections']['.text']['data']
  assert not (directory/'undefined.stdout').read_bytes()
  assert abi_records(path)==compiled['public_abi']
  commands=json.loads((directory/'compile-commands.json').read_bytes())
  assert len(commands)==2
  for row in commands:
   assert row['exit']==0 and row['environment']=={'PATH':''} and row['stdin_sha256']==sha(adapted)
   assert row['stdout_sha256']==sha(raw) and row['stderr_sha256']==sha(b'')
 assert read_receipt(compiled['objects']['original'])==Path(baseline['inventory']['object_paths'][27]).read_bytes()
def verify(report_path,output):
 output.mkdir(parents=True,exist_ok=False)
 result=dict(schema=SCHEMA+'.verification',status='FAIL',compiler_calls=0,
  native_owner_calls=0,guest_executions=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
 try:
  saved_bytes=report_path.read_bytes();report=json.loads(saved_bytes)
  assert report['schema']==SCHEMA and report['status']=='LINKED_STATIC'
  for key in ('ordinary_owner_calls','guest_executions','physical_publication_executions','assembler_calls'):
   assert report[key]==0
  assert report['default_runtime_adopted'] is False and report['original_runtime_modified'] is False
  assert report['compiler_calls']==4 and report['linked_native_objects']==103 and report['retained_native_objects']==102
  assert report['changed_native_indices']==[27] and report['full_linux_acceptance']=='HOLD'
  baseline,qualified,inputs=load_inputs(Path(report['inputs']['baseline']['path']),Path(report['inputs']['ordinary_qualification']['path']))
  assert inputs==report['inputs']
  gate=original_gate(inputs['baseline']['path'],output)
  sources=source_manifest(baseline,qualified);assert sources==report['source_inputs']==report['source_inputs_after']
  captured=Path(report['output'])/'inputs/source'
  assert {str(p.relative_to(captured)) for p in captured.rglob('*') if p.is_file()}==set(sources)
  for name,row in sources.items():assert (captured/name).read_bytes()==read_receipt(row)
  for key,row in inputs.items():
   assert (Path(report['output'])/'inputs'/(key+'.json')).read_bytes()==read_receipt(row)
  verify_compilation(report,baseline,qualified)
  inventory=report['inventory']
  comparison=immutable_objects(baseline,inventory,report['parser']['objects']['candidate'])
  assert comparison==report['object_comparison']==report['object_comparison_after']
  assert read_receipt(report['observer'])==read_receipt(baseline['observer'])
  assert prior.observer_provider_bindings(inventory,read_receipt(report['observer']))==report['observer_providers']
  assert report['tools']==baseline['tools']
  for row in report['tools'].values():read_receipt(row)
  sealing=report['sealed_inputs']
  assert prior.descriptor_binding(sealing,inventory,read_receipt(report['linker']))==report['descriptor_binding']
  commands=report['commands'];directory=Path(report['output']);tools=report['tools']
  assert json.loads((directory/'commands.json').read_bytes())==commands and len(commands)==3
  native=sealing['native_descriptors'];host=sealing['host_descriptors']
  expected=[
   [tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T','/proc/self/fd/'+str(host[1]),'-o',report['linked']['path'],'/proc/self/fd/'+str(host[0]),*['/proc/self/fd/'+str(fd) for fd in native]],
   [tools['nm']['path'],'-u',report['linked']['path']],
   [tools['objcopy']['path'],'-O','elf32-i386',report['linked']['path'],report['image']['path']]]
  for row,label,command,descriptors in zip(commands,('link','undefined','convert'),expected,(native+host,[],[]),strict=True):
   assert row['label']==label and row['command']==command and row['inherited_descriptors']==descriptors
   assert row['cwd']==report['output'] and row['environment']=={'PATH':''}
   assert row['exit_code']==0 and row['timeout_seconds']==90 and row['timed_out'] is False
   for stream in ('stdout','stderr'):
    content=read_receipt(row[stream])
    assert row[stream]['path']==str(directory/(label+'.'+stream))
    if label=='undefined' and stream=='stdout':assert not content.strip()
  read_receipt(report['linked']);read_receipt(report['image'])
  linked=Path(report['linked']['path']);image=Path(report['image']['path'])
  assert native_binding(baseline,inventory,linked,image)==report['executable_binding']
  original,selection,successor=[json.loads(read_receipt(baseline['inputs'][k])) for k in ('original','selection','successor')]
  assert prior.provider_binding(original,selection,successor,inventory)==report['provider_binding']
  assert prior.observer_linked_calls(read_receipt(report['observer']),linked,image)==report['observer_linked_calls']
  proofs=prior.static_proofs(report);assert proofs==report['static_proofs']
  assert report['original_static_proofs']==baseline['static_proofs']
  assert report_path.read_bytes()==saved_bytes
  result.update(status='PASS',input=identity(report_path),original_gate=gate,
   retained_native_objects=102,changed_native_indices=[27],all_native_relocations=174,
   complete_allocated_observer_bytes_verified=True,all_profile_metadata_bytes_unchanged=True,
   original_stack_gate_unmodified=True,static_proofs=proofs)
 except Exception as error:
  result['error']=repr(error);raise
 finally:write_json(output/'report.json',result)
 print(json.dumps({'status':result['status'],'report':identity(output/'report.json'),
  'compiler_calls':0,'native_owner_calls':0,'guest_executions':0},sort_keys=True))
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--baseline-report',type=Path);parser.add_argument('--ordinary-report',type=Path)
 parser.add_argument('--compiler-dir',type=Path);parser.add_argument('--output',type=Path,required=True)
 parser.add_argument('--verify-only',type=Path);args=parser.parse_args()
 if args.verify_only:
  assert args.baseline_report is None and args.ordinary_report is None and args.compiler_dir is None
  verify(args.verify_only.resolve(),args.output.resolve())
 else:
  assert args.baseline_report is not None and args.ordinary_report is not None and args.compiler_dir is not None
  build(args.output.resolve(),args.baseline_report.resolve(),args.ordinary_report.resolve(),args.compiler_dir.resolve())
if __name__=='__main__':main()
