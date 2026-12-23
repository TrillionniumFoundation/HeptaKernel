#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Snapshot the retained V1 image through its real mappings into an active workspace."""
from __future__ import annotations
import argparse,json,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Image snapshot bootstrap requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_task_pair_image_plan_v1_runtime as image_plan
domain=image_plan.domain
import author_task_pair_image_snapshot_v1 as snapshoter
pairboot,lease,prior,original,component=domain.pairboot,domain.lease,domain.prior,domain.original,domain.component
sha,identity,write_json=domain.sha,domain.identity,domain.write_json
object_elf,image_elf,section_bytes=domain.object_elf,domain.image_elf,domain.section_bytes
request_words,EXPECTED,LINKER=domain.request_words,domain.EXPECTED,domain.LINKER
ROOT_LAYOUT,EXPORTS,DOMAIN_ROOT_LAYOUT,DOMAIN_EXPORT=domain.ROOT_LAYOUT,domain.EXPORTS,domain.DOMAIN_ROOT_LAYOUT,domain.DOMAIN_EXPORT
run_saved,output_files=domain.run_saved,domain.output_files
SCHEMA='heptakernel.disk-init-task-pair-image-snapshot-runtime.v1'
ABI=ROOT/'compatibility/disk-init-task-pair-image-snapshot-v1-abi.json'
BASE_SHA='b667647f9d8accc8fed994c3e77f5cb3c006d64cefd235936639571620777212'
BASE_VERIFIER_SHA='8da37a872c97e94419ad22e961af013c75fc652ddfae14fcf5f2bfb77bbd736a'
NATIVE_SHA='4df637a9ff4e6129649d9602af80f7da8a1bbab8fc3e7551316f39dc2e809f7d'
NATIVE_OBJECT_SHA='e8590dc6497965ee2ed10e1fd7144a4fa91b345bbbc42569979bafde40266173'
NATIVE_SOURCE_SHA='3c10a71bd8786b61646ec81a52bbb325e47ab837269fff1ef4c0c39625347d7b'
STRICT_SHA='d586a52010e9ce7a730cc5bd7a3cb80f63b48ec575205bd4664bf5fb90e56c03'
STRICT_CHECKER_SHA='dd2eff502113b9df2cc81b01aa7ec50a3752ea066c1bbe9a60de2eb2255060af'
PLAN_EXPORT='native_task_pair_image_plan_v1'
PLAN_ROOT_LAYOUT=[('plan','task_pair_image_plan',0x561000,1024),('observations','task_pair_image_plan_results',0x561400,24)]
SNAPSHOT_EXPORT='native_task_pair_image_snapshot_v1'
SNAPSHOT_ROOT_LAYOUT=[('observations','task_pair_image_snapshot_results',0x562000,24)]
SNAPSHOT_VIEWS=[('code',0x40000000,4096),('data',0x40004000,16384),('work',0x620000,24576)]
END=0x563000
domain_request_words=domain.domain_request_words

def transport():
 code=b'\n.section .text,"ax",@progbits\n'+b'''task_pair_image_snapshot_begin:
    testq %rax,%rax
task_pair_image_snapshot_plan_guard:
    jne halt_forever
task_pair_image_snapshot_arguments:
    movl $0x40000000,%edi
    movl $4096,%esi
    movl $0x40004000,%edx
    movl $16384,%ecx
    movl $0x620000,%r8d
    movl $24576,%r9d
task_pair_image_snapshot_mark:
    movq $1,task_pair_image_snapshot_results+8(%rip)
task_pair_image_snapshot_call:
    call native_task_pair_image_snapshot_v1
task_pair_image_snapshot_return:
    movq %rax,task_pair_image_snapshot_results(%rip)
task_pair_image_snapshot_finish:
    movq $1,task_pair_image_snapshot_results+16(%rip)
task_pair_image_snapshot_stop:
    jmp halt_forever
task_pair_image_snapshot_transport_end:
'''
 storage=b'''\n.section .bss,"aw",@nobits
.balign 4096
.global task_pair_image_snapshot_results,task_pair_image_snapshot_results_end
task_pair_image_snapshot_results: .skip 24
task_pair_image_snapshot_results_end:
.balign 4096
.section .note.GNU-stack,"",@progbits
'''
 return code,storage

def derive_boot():
 old=image_plan.derive_boot();before=b'task_pair_image_plan_stop:\n    jmp halt_forever\n'
 after=b'task_pair_image_plan_stop:\n    .byte 0xe9\n    .long task_pair_image_snapshot_begin - . - 4\n'
 anchor=b'task_pair_image_plan_transport_end:\n';assert old.count(before)==old.count(anchor)==1
 code,storage=transport();result=old.replace(before,after,1).replace(anchor,anchor+code,1)+storage
 assert result[:-len(storage)].replace(code,b'',1).replace(after,before,1)==old
 assert result.count(b'call '+SNAPSHOT_EXPORT.encode()+b'\n')==1
 assert not any(x in code for x in (b'%rsp',b'push',b'pop',b'stack'))
 return result

def predecessor(path,*,run_verifier=True,output=None):
 path=Path(path).resolve();rid=identity(path);assert rid['sha256']==BASE_SHA
 base=json.loads(path.read_bytes());assert base['schema']==image_plan.SCHEMA and base['status']=='BUILT'
 assert base['variant']=='production' and base['sealed_inputs']['objects']==111
 verifier=base['source_inputs']['tools/build_disk_init_task_pair_image_plan_v1_runtime.py']
 assert verifier['sha256']==BASE_VERIFIER_SHA and identity(verifier['path'])==verifier
 assert sha(Path(image_plan.__file__).read_bytes())==BASE_VERIFIER_SHA
 for name,row in base['source_inputs'].items():
  assert identity(row['path'])==row and sha((ROOT/name).read_bytes())==row['sha256'],name
 if run_verifier:run_saved(verifier['path'],path,'BUILT',output=output,label='original-111-saved')
 assert identity(path)==rid
 return base,dict(report=rid,verifier=verifier,original_saved_verifier_required=True,
  original_source_root_preserved=True,historical_source_copies_byte_equal=True)

def native_snapshot(path,strict_path,*,run_verifier=True,output=None):
 path=Path(path).resolve();strict_path=Path(strict_path).resolve();rid,sid=identity(path),identity(strict_path)
 assert rid['sha256']==NATIVE_SHA and sid['sha256']==STRICT_SHA
 native=json.loads(path.read_bytes());strict=json.loads(strict_path.read_bytes())
 assert native['schema']=='heptakernel.task-pair-image-snapshot-native.v1' and native['status']==strict['status']=='PASS'
 assert native['subject_calls']==64 and native['positive_calls']==18
 assert native['object']['sha256']==NATIVE_OBJECT_SHA and identity(native['object']['path'])==native['object']
 assert native['binding']['stack']['required']==12880 and native['binding']['stack']['capacity']==65536
 assert strict['report']==rid and strict['actual_original_calls']==64 and len(strict['mutation_refusals'])==7
 checker=strict['reviewer'];assert checker['sha256']==STRICT_CHECKER_SHA and identity(checker['path'])==checker
 assert sha(snapshoter.SOURCE.read_bytes())==NATIVE_SOURCE_SHA
 for row in native['source_inputs']:assert identity(row['path'])==row
 if run_verifier:
  assert output is not None
  commands=[];args=[sys.executable,'-I','-S','-B',checker['path'],'--report',path,'--output',Path(output)/'snapshot-saved-replay.json']
  raw=prior.command(output,'snapshot-saved-replay',args,commands)
  assert json.loads(raw)['status']=='PASS' and not Path(commands[0]['stderr']['path']).read_bytes()
 assert identity(path)==rid and identity(strict_path)==sid
 return native,dict(report=rid,strict_saved=sid,verifier=checker,exact_whole_object=native['object'],
  original_native_calls=64,new_native_calls=0,original_strict_saved_verifier_required=True)

def selected_objects(base,native):
 paths,hashes=list(base['native_objects']['paths']),list(base['native_objects']['sha256'])
 assert len(paths)==len(set(paths))==len(hashes)==111
 for p,h in zip(paths,hashes,strict=True):assert sha(Path(p).read_bytes())==h
 paths.append(native['object']['path']);hashes.append(NATIVE_OBJECT_SHA)
 assert len(paths)==len(set(paths))==len(hashes)==112
 return paths,hashes

def contract():
 value=json.loads(ABI.read_bytes())
 assert value['schema']=='heptakernel.disk-init-task-pair-image-snapshot-abi.v1'
 assert value['snapshot_source_sha256']==NATIVE_SOURCE_SHA and value['snapshot_object_sha256']==NATIVE_OBJECT_SHA
 assert value['roots']==[dict(name=n,symbol=s,address=a,bytes=b) for n,s,a,b in SNAPSHOT_ROOT_LAYOUT]
 assert value['views']==[dict(role=n,virtual=a,bytes=b) for n,a,b in SNAPSHOT_VIEWS]
 assert value['resident_end']==END and value['resident_ceiling']==0x5de000
 assert value['native_objects']==112 and value['external_rel32_calls']==147 and value['export_called']==SNAPSHOT_EXPORT
 assert value['old_image_page_writes']==value['live_grants']==0
 assert value['ownership_handoff_qualified'] is value['default_profile_changed'] is False
 assert value['workspace_pages_written_per_success']==6 and value['old_claim_retained_until_boot_halt'] is True
 return value

BINDER_CHANGES={'native_image_binding': [['len(native_rows) == 111', 'len(native_rows) == 112'], ['native_objects=111,', 'native_objects=112,'], ['preserved_original_objects=110,', 'preserved_original_objects=111,']], 'physical_and_transport': [["s['__kernel_end'] == 0x562000", "s['__kernel_end'] == 0x563000"]], 'pair_transport_binding': [], 'domain_transport_binding': [], 'plan_transport_binding': [["relative(start,b'\\xe9',s['halt_forever'])", "relative(start,b'\\xe9',s['task_pair_image_snapshot_begin'])"], ["s['task_pair_image_plan_transport_end']==s['anon_init_arguments_site']", "s['task_pair_image_plan_transport_end']==s['task_pair_image_snapshot_begin']"]]}

def binder_derivations():
 result={}
 for name,changes in BINDER_CHANGES.items():
  old=prior.claim.ram.python_function_bytes(Path(image_plan.__file__).read_bytes(),name)
  new=prior.claim.ram.python_function_bytes(Path(__file__).read_bytes(),name);expected=old
  for before,after in changes:
   assert expected.count(before.encode())==1;expected=expected.replace(before.encode(),after.encode(),1)
  assert expected==new,name
  for before,after in reversed(changes):expected=expected.replace(after.encode(),before.encode(),1)
  assert expected==old
  result[name]=dict(original=prior.claim.ram.bytes_identity(old),derived=prior.claim.ram.bytes_identity(new),
   replacements=changes,complete_forward_and_inverse_equal=True)
 return dict(functions=result,old_resident_end=image_plan.END,new_resident_end=END,
  domain_roots_checked_against_original_105=True,all_111_writable_symbols_checked=True)

def snapshot_transport_binding(executable,base,physical,lease_bound,pair_bound,domain_bound,plan_bound):
 s=physical['symbols'];occupied=[(r['name'],r['start'],r['end']-r['start']) for r in physical['resident_roots']]
 occupied.append(('claim',s['workspace_claim_control'],24640))
 occupied.extend((r['name'],r['address'],r['bytes']) for r in lease_bound['roots']+pair_bound['roots']+domain_bound['roots']+plan_bound['roots'])
 roots=[]
 for name,symbol,address,size in SNAPSHOT_ROOT_LAYOUT:
  assert s[symbol]==address and s[symbol+'_end']==address+size
  assert base['physical_binding']['symbols']['__kernel_end']<=address<address+size<=END<=0x5de000
  for other,begin,extent in occupied:assert address+size<=begin or begin+extent<=address,(name,other)
  roots.append(dict(name=name,symbol=symbol,address=address,bytes=size))
 assert END<=0x5de000<0x61f000<0x620000<0x626000<0x720000
 images=[image_elf(Path(executable[k]['path']).read_bytes()) for k in ('linked','image')];chunks=[]
 def exact(address,body,label):
  for image in images:assert section_bytes(image,address,len(body))==body,label
  chunks.append(dict(address=address,bytes=len(body),hex=body.hex(),label=label));return address+len(body)
 def relative(address,opcode,target,tail=b''):return opcode+struct.pack('<i',target-address-len(opcode)-4-len(tail))+tail
 assert exact(s['task_pair_image_snapshot_begin'],b'\x48\x85\xc0','full-u64 planner status guard')==s['task_pair_image_snapshot_plan_guard']
 start,after=s['task_pair_image_snapshot_plan_guard'],s['task_pair_image_snapshot_arguments']
 if after-start==2:guard=b'\x75'+struct.pack('<b',s['halt_forever']-after)
 else:
  assert after-start==6;guard=relative(start,b'\x0f\x85',s['halt_forever'])
 assert exact(start,guard,'planner refusal skips snapshot')==after
 args=b'\xbf'+struct.pack('<I',0x40000000)+b'\xbe'+struct.pack('<I',4096)+b'\xba'+struct.pack('<I',0x40004000)+b'\xb9'+struct.pack('<I',16384)+b'\x41\xb8'+struct.pack('<I',0x620000)+b'\x41\xb9'+struct.pack('<I',24576)
 assert exact(after,args,'real original user mappings and active workspace')==s['task_pair_image_snapshot_mark']
 start=s['task_pair_image_snapshot_mark']
 assert exact(start,relative(start,b'\x48\xc7\x05',s['task_pair_image_snapshot_results']+8,struct.pack('<I',1)),'call observation')==s['task_pair_image_snapshot_call']
 start=s['task_pair_image_snapshot_call']
 assert exact(start,relative(start,b'\xe8',s[SNAPSHOT_EXPORT]),'exact ordinary snapshot')==s['task_pair_image_snapshot_return']
 start=s['task_pair_image_snapshot_return']
 assert exact(start,relative(start,b'\x48\x89\x05',s['task_pair_image_snapshot_results']),'complete u64 result')==s['task_pair_image_snapshot_finish']
 start=s['task_pair_image_snapshot_finish']
 assert exact(start,relative(start,b'\x48\xc7\x05',s['task_pair_image_snapshot_results']+16,struct.pack('<I',1)),'completion observation')==s['task_pair_image_snapshot_stop']
 start=s['task_pair_image_snapshot_stop']
 assert exact(start,relative(start,b'\xe9',s['halt_forever']),'retain original claim until boot halt')==s['task_pair_image_snapshot_transport_end']
 assert s['task_pair_image_snapshot_transport_end']==s['anon_init_arguments_site']
 assert all(a['address']+a['bytes']==b['address'] for a,b in zip(chunks,chunks[1:]))
 for image in images:
  bss=image['sections']['.bss'];assert bss['type']==8 and bss['address']<=SNAPSHOT_ROOT_LAYOUT[0][2]
  assert SNAPSHOT_ROOT_LAYOUT[-1][2]+24<=bss['address']+bss['size']
  for segment in image['segments']:
   if segment['type']==1 and segment['flags']&2:assert segment['physical']+segment['file_bytes']<=SNAPSHOT_ROOT_LAYOUT[0][2]
 return dict(roots=roots,resident_end=END,resident_margin=0x5de000-END,
  six_word_arguments=[0x40000000,4096,0x40004000,16384,0x620000,24576],
  complete_transport_chunks=chunks,complete_new_transport_bytes=sum(c['bytes'] for c in chunks),
  authority='unchanged actual V1 paging and ACTIVE workspace lease in exclusive BSP before halt',
  original_prefix_bound=True,no_RSP_instruction_added=True,legacy_claim_type='HKUSR001',legacy_claim_retyped=False,
  code_virtual=0x40000000,data_virtual=0x40004000,workspace_virtual=0x620000,workspace_physical=0x620000,
  workspace_bytes=24576,snapshot_payload_bytes=20480,workspace_pages_written_per_success=6,
  old_image_page_writes=0,live_grants=0,ownership_handoff_qualified=False,original_claim_retained_until_halt=True,
  static_binding_only=True,actual_mapping_and_physical_bytes_require_guest_observation=True)

def complete_stack(executable,symbols):
 measured=lease.boot_stack(executable,symbols);entries={row['start'] for row in measured['functions']}
 called=[*EXPORTS,DOMAIN_EXPORT,PLAN_EXPORT,SNAPSHOT_EXPORT];assert all(symbols[n] in entries for n in called)
 return dict(original_boot_analysis=measured,scope='exclusive BSP through paired domain, image plan and retained-image snapshot',
  original_analyzer_and_policy_unchanged=True,required_exports_reachable=called,
  required_stack_bytes=measured['required_stack_bytes'],maximum_stack_bytes=measured['maximum_stack_bytes'],
  capacity=65536,no_stack_enlargement=True,no_RSP_reset=True)

def source_paths(base):
 return sorted({ROOT/name for name in base['source_inputs']}|{Path(__file__).resolve(),ABI,snapshoter.SOURCE,snapshoter.ABI,Path(snapshoter.__file__)})

def bindings(executable,base,paths,hashes):
 old110=json.loads(Path(base['predecessor']['report']['path']).read_bytes())
 old105=json.loads(Path(old110['predecessor']['report']['path']).read_bytes());ancestor,_=domain.ancestral_lease(old105)
 physical,leased=physical_and_transport(executable,base,'production')
 pair=pair_transport_binding(executable,ancestor,physical,leased)
 contexts=domain_transport_binding(executable,old105,physical,leased,pair)
 planned=plan_transport_binding(executable,old110,physical,leased,pair,contexts)
 return dict(physical_binding=physical,lease_binding=leased,pair_binding=pair,domain_binding=contexts,image_plan_binding=planned,
  image_snapshot_binding=snapshot_transport_binding(executable,base,physical,leased,pair,contexts,planned),
  observer_binding=prior.observer_binding(executable['observer']['path'],executable['linked']['path'],executable['image']['path']),
  retained_calls=original.call_binding(executable['linked']['path'],executable['image']['path'],physical['symbols']),
  boot_stack=complete_stack(executable,physical['symbols']))

def verify(report,*,verify_predecessors=True):
 if not isinstance(report,dict):report=json.loads(Path(report).read_bytes())
 assert report['schema']==SCHEMA and report['status']=='BUILT' and report['variant']=='production'
 base,bid=predecessor(report['predecessor']['report']['path'],run_verifier=verify_predecessors)
 native,nid=native_snapshot(report['snapshot_native']['report']['path'],report['snapshot_native']['strict_saved']['path'],run_verifier=False)
 assert report['predecessor']==bid and report['snapshot_native']==nid
 paths,hashes=selected_objects(base,native);assert report['native_objects']==dict(paths=paths,sha256=hashes)
 assert report['contract']==contract() and report['binder_derivations']==binder_derivations()
 assert report['linker_derivation']==lease.linker_binding()
 output=Path(report['output']).resolve();assert (output/'boot.S').read_bytes()==derive_boot()
 executable=report['executable']
 for key in ('linked','image','observer','linker'):assert identity(executable[key]['path'])==executable[key]
 assert executable['executable_binding']==native_image_binding(paths,hashes,executable['linked']['path'],executable['image']['path'])
 for key,value in bindings(executable,base,paths,hashes).items():assert report[key]==value,key
 assert report['source_inputs']=={str(p.relative_to(ROOT)):identity(p) for p in source_paths(base)}
 for name,row in report['source_inputs'].items():assert sha((output/'inputs'/name).read_bytes())==row['sha256']
 for row in report['tools'].values():assert identity(row['path'])==row
 for command in report['commands']:
  assert command['returncode']==0
  for k in ('stdout','stderr'):assert identity(command[k]['path'])==command[k]
 assert json.loads((output/'original-111-saved.stdout').read_bytes())['status']=='BUILT'
 assert json.loads((output/'snapshot-saved-replay.stdout').read_bytes())['status']=='PASS'
 assert json.loads((output/'snapshot-saved-replay.json').read_bytes())['status']=='PASS'
 for name in ('original-111-saved.stderr','snapshot-saved-replay.stderr'):assert not (output/name).read_bytes()
 assert report['sealed_inputs']==dict(objects=112,object_sha256=hashes,seals=15,observer_seals=15)
 for key in ('guest_executions','subject_entry_calls','physical_page_writes','live_grants'):assert report[key]==0
 for key in ('runtime_qualified','default_profile_changed','legacy_claim_retyped','ownership_handoff_qualified'):assert report[key] is False
 assert report['full_linux_acceptance']=='HOLD' and report['output_files']==output_files(output)
 return report

def build(output,prior_report,native_report,strict_report):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status='BUILDING',output=str(output),variant='production',guest_executions=0,subject_entry_calls=0,
  runtime_qualified=False,physical_page_writes=0,live_grants=0,legacy_claim_retyped=False,ownership_handoff_qualified=False,
  default_profile_changed=False,full_linux_acceptance='HOLD')
 try:
  base,bid=predecessor(prior_report,output=output);native,nid=native_snapshot(native_report,strict_report,output=output)
  paths,hashes=selected_objects(base,native)
  report.update(predecessor=bid,snapshot_native=nid,native_objects=dict(paths=paths,sha256=hashes),
   contract=contract(),binder_derivations=binder_derivations(),linker_derivation=lease.linker_binding(),commands=[],
   source_inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths(base)},
   tools={n:identity(shutil.which(n)) for n in ('cc','ld','nm','objcopy','objdump')})
  for name,row in report['source_inputs'].items():
   target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes((ROOT/name).read_bytes());assert sha(target.read_bytes())==row['sha256']
  source=output/'boot.S';source.write_bytes(derive_boot());commands=report['commands']
  observers=[output/('observer-'+str(n)+'.o') for n in range(2)]
  for index,obj in enumerate(observers):prior.command(output,'assemble-'+str(index),[report['tools']['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',source,'-o',obj],commands)
  assert observers[0].read_bytes()==observers[1].read_bytes();observer=observers[0]
  dis=prior.command(output,'disassembly',[report['tools']['objdump']['path'],'-dr',observer],commands).decode();original.check_assembly_disassembly(dis,observer)
  linked,image=output/'guest.elf',output/'guest32.elf'
  with prior.claim.unified.sealed_objects([observer],[sha(observer.read_bytes())]) as boot,prior.claim.unified.sealed_objects(paths,hashes) as native:
   prior.command(output,'link',[report['tools']['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',LINKER,'-o',linked,*boot['paths'],*native['paths']],commands,pass_fds=boot['descriptors']+native['descriptors'])
   prior.claim.unified.verify_originals([observer],boot['payloads']);prior.claim.unified.verify_originals(paths,native['payloads'])
   report['sealed_inputs']=dict(objects=112,object_sha256=native['sha256'],seals=native['seals'],observer_seals=boot['seals'])
  assert not prior.command(output,'undefined',[report['tools']['nm']['path'],'-u',linked],commands).strip()
  prior.command(output,'convert',[report['tools']['objcopy']['path'],'-O','elf32-i386',linked,image],commands)
  executable=dict(linked=identity(linked),image=identity(image),observer=identity(observer),linker=identity(LINKER),
   executable_binding=native_image_binding(paths,hashes,linked,image))
  report.update(executable=executable,**bindings(executable,base,paths,hashes),status='BUILT')
  report['output_files']=output_files(output);write_json(output/'report.json',report)
  verify(json.loads((output/'report.json').read_bytes()),verify_predecessors=False)
 except BaseException as error:report.update(status='FAIL',error=repr(error));raise
 finally:report['output_files']=output_files(output);write_json(output/'report.json',report)
 return report

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ('prior-report','native-report','strict-report','output','verify-report'):p.add_argument('--'+name,type=Path)
 a=p.parse_args()
 if a.verify_report:r=verify(a.verify_report)
 else:
  assert a.prior_report and a.native_report and a.strict_report and a.output;r=build(a.output,a.prior_report,a.native_report,a.strict_report)
 print(json.dumps(dict(status=r['status'],output=r['output'],native_objects=112,required_stack_bytes=r['boot_stack']['required_stack_bytes']),sort_keys=True))

def native_image_binding(paths, hashes, linked, boot):
    images = [image_elf(Path(p).read_bytes()) for p in (linked, boot)]
    assert [i["bits"] for i in images] == [64,32]
    native_rows, metadata, inventory, exports = [], {}, [], {}
    for index, (path, digest) in enumerate(zip(paths, hashes, strict=True)):
        raw = Path(path).read_bytes()
        assert sha(raw) == digest
        parsed = object_elf(raw)
        assert struct.unpack_from("<HHI",raw,16) == (1,62,1)
        text = parsed["sections"][".text"]
        public = {name:row for name,row in parsed["symbols"].items()
            if row["info"] == 18 and row["section"] == text["index"]}
        assert public and not set(public) & set(exports)
        bases = {images[0]["symbols"][name]["value"] - row["value"] for name,row in public.items()}
        assert len(bases) == 1
        base = bases.pop()
        wanted = bytearray(text["data"])
        relocation = parsed["sections"].get(".rela.text",dict(size=0,data=b""))
        assert all(not row["size"] or name == ".rela.text"
            for name,row in parsed["sections"].items() if row["type"] in (4,9))
        calls = []
        for at in range(0,relocation["size"],24):
            offset,info,addend = struct.unpack_from("<QQq",relocation["data"],at)
            assert info & 0xffffffff == 4 and addend == -4
            assert 1 <= offset and offset+4 <= len(wanted)
            assert wanted[offset-1] == 0xe8 and wanted[offset:offset+4] == bytes(4)
            symbol = parsed["records"][info >> 32]
            assert symbol["section"] == 0
            target = symbol["name"]
            address = images[0]["symbols"][target]["value"]
            delta = address + addend - base - offset
            assert -(1 << 31) <= delta < 1 << 31
            struct.pack_into("<i",wanted,offset,delta)
            calls.append(dict(offset=offset,target=target,address=address,displacement=delta))
        for image in images:
            assert section_bytes(image,base,len(wanted)) == wanted
            for name,row in public.items():
                actual = image["symbols"][name]
                assert actual["value"] == base + row["value"]
                assert actual["size"] == row["size"] and actual["info"] == row["info"] == 18
        bound = dict(path=str(Path(path).resolve()),object_sha256=digest,
            text_base=base,text_bytes=len(wanted),original_text_sha256=sha(text["data"]),
            loaded_text_sha256=sha(wanted),exports={name:base+row["value"] for name,row in public.items()},
            relocations=calls)
        exports.update(bound["exports"])
        blocks = []
        for name,section in parsed["sections"].items():
            if name.startswith(".hia."):
                assert (section["type"],section["flags"],section["alignment"]) == (1,0,8)
                assert section["size"] % 8 == 0
                body = metadata.setdefault(name,bytearray())
                offset = len(body)
                assert offset % 8 == 0
                body.extend(section["data"])
                blocks.append(dict(section=name,offset=offset,bytes=section["size"],
                    sha256=sha(section["data"])))
            elif section["flags"] & 2 and name != ".text":
                assert section["size"] == 0
        bound["metadata_blocks"] = blocks
        native_rows.append(bound)
        inventory.append(dict(index=index,object=identity(path),metadata_blocks=blocks))
    spans = sorted((row["text_base"],row["text_base"]+row["text_bytes"]) for row in native_rows)
    assert all(a[1] <= b[0] for a,b in zip(spans,spans[1:]))
    assert len(native_rows) == 112 and sum(len(row["relocations"]) for row in native_rows) == 147
    metadata_rows = {}
    result_images = []
    for image in images:
        actual = {name:row["value"] for name,row in image["symbols"].items()
            if row["info"] == 18 and row["section"] == image["sections"][".text"]["index"]}
        assert actual == exports
        assert {name for name in image["sections"] if name.startswith(".hia.")} == set(metadata)
        for name,raw in metadata.items():
            section = image["sections"][name]
            assert (section["type"],section["flags"],section["alignment"]) == (1,0,8)
            assert section["data"] == raw
            metadata_rows[name] = dict(bytes=len(raw),sha256=sha(raw),alignment=8)
        loads = [{k:s[k] for k in ("type","flags","address","physical","file_bytes","memory_bytes","alignment")}
            for s in image["segments"] if s["type"] == 1]
        result_images.append(dict(bits=image["bits"],native=native_rows,load_segments=loads))
    allocated = [{name:(s["address"],s["size"],s["type"],s["flags"],s["data"])
        for name,s in image["sections"].items() if s["flags"]&2} for image in images]
    assert allocated[0] == allocated[1]
    assert result_images[0]["load_segments"] == result_images[1]["load_segments"]
    return dict(images=result_images,all_native_text_bytes_bound=True,allocated_sections_identical=True,
        whole_native_metadata=metadata_rows,metadata_inventory=inventory,native_objects=112,
        native_external_call_sites=147,preserved_original_objects=111,added_unique_objects=1,
        shared_provider_objects=0,unified_mixed_profile_gate_claimed=False)


def physical_and_transport(executable, base, variant):
    physical = original.physical_binding(executable['linked']['path'])
    s, old = physical['symbols'], base['physical_binding']['symbols']
    previous = image_elf(Path(base['executable']['linked']['path']).read_bytes())
    unchanged_symbols = {}
    for name, symbol in previous['symbols'].items():
        if name != '__kernel_end' and symbol['section'] in (previous['sections']['.data']['index'], previous['sections']['.bss']['index']):
            assert s[name] == old[name], ('moved original writable symbol', name)
            unchanged_symbols[name] = s[name]
    image = image_elf(Path(executable['linked']['path']).read_bytes())
    assert all(segment['physical'] + segment['memory_bytes'] <= 0x400000
        for segment in image['segments'] if segment['type'] == 1 and segment['flags'] == 5)
    assert s['workspace_claim_control'] == 0x4d2000
    assert s['workspace_claim_control_end'] == 0x4d8040
    assert s['workspace_lease_before'] == 0x4d9000
    assert s['workspace_lease_candidate'] == 0x4df000
    assert s['workspace_lease'] == 0x4e5000 and s['workspace_lease_end'] == 0x4e5080
    assert s['workspace_lease_request'] == 0x4e6000
    assert s['workspace_lease_request_end'] == 0x4e6080 and s['__kernel_end'] == 0x563000
    roots = [('before', s['workspace_lease_before'], 24576),
        ('candidate', s['workspace_lease_candidate'], 24576), ('lease', s['workspace_lease'], 128),
        ('observations', s['workspace_lease_results'], 24), ('request', s['workspace_lease_request'], 128)]
    forbidden = [(r['name'], r['start'], r['end'] - r['start']) for r in physical['resident_roots']]
    forbidden += [('physical-claim', s['workspace_claim_control'], 24640)]
    for name, first, size in roots:
        assert 0x4d9000 <= first < first + size <= s['__kernel_end'] <= 0x5de000
        for other, begin, extent in forbidden + [r for r in roots if r[0] != name]:
            assert first + size <= begin or begin + extent <= first, (name, other)
    assert s['loader_alias_retire_guard_return'] == s['workspace_lease_prepare_site']
    wanted = struct.pack('<16Q', *request_words(s, variant))
    prepared = bytearray()
    for index, value in enumerate(request_words(s, variant)):
        prepared += b'\x48\xb8' + struct.pack('<Q', value)
        following = s['workspace_lease_prepare_site'] + len(prepared) + 7
        prepared += b'\x48\x89\x05' + struct.pack('<i', s['workspace_lease_request'] + index * 8 - following)
    assert len(prepared) == 272
    assert s['workspace_lease_prepare_site'] + len(prepared) == s['workspace_lease_arguments_site']
    transfers = []
    for index, suffix in enumerate(('', '_repeat')[:len(EXPECTED[variant])]):
        prefix = 'workspace_lease' + suffix
        site, call, ret = (s[prefix + n] for n in ('_arguments_site', '_call_site', '_call_return'))
        arg = b'\x48\x8d\x3d' + struct.pack('<i', s['workspace_lease_request'] - (site + 7))
        opcode = b'\xe8' + struct.pack('<i', s[component.EXPORT] - (call + 5))
        result = b'\x48\x89\x05' + struct.pack('<i', s['workspace_lease_results'] + index * 8 - (ret + 7))
        assert site + 7 == call and call + 5 == ret
        transfers.append(dict(argument_site=site, call_site=call, return_site=ret,
            argument_hex=arg.hex(), call_hex=opcode.hex(), result_hex=result.hex()))
        for key in ('linked', 'image'):
            image = image_elf(Path(executable[key]['path']).read_bytes())
            assert section_bytes(image, site, 7) == arg and section_bytes(image, call, 5) == opcode
            assert section_bytes(image, ret, 7) == result
    stop = s['workspace_lease_stop_site']
    jump = b'\xe9' + struct.pack('<i', s['task_pair_bootstrap_begin'] - (stop + 5))
    assert stop + 5 == s['workspace_lease_stop_return'] == s['task_pair_bootstrap_begin']
    done_site = stop - 11
    done = b'\x48\xc7\x05' + struct.pack('<i', s['workspace_lease_done'] - (done_site + 11)) + struct.pack('<I', 1)
    for key in ('linked', 'image'):
        image = image_elf(Path(executable[key]['path']).read_bytes())
        assert section_bytes(image, s['workspace_lease_prepare_site'], len(prepared)) == prepared
        bss = image['sections']['.bss']
        assert bss['type'] == 8 and bss['address'] <= s['workspace_lease_request']
        assert s['workspace_lease_request'] + 128 <= bss['address'] + bss['size']
        assert section_bytes(image, done_site, 11) == done and section_bytes(image, stop, 5) == jump
    guard_start = s['loader_alias_retire_call_return']
    guard = b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', s['fatal_status'] - (guard_start + 9))
    assert guard_start + 9 == s['workspace_lease_prepare_site']
    assert section_bytes(image_elf(Path(executable['linked']['path']).read_bytes()), guard_start, 9) == guard
    return physical, dict(roots=[dict(name=n, address=a, bytes=b) for n, a, b in roots],
        original_writable_symbol_addresses_unchanged=True, fixed_stack_bytes=dict(boot=65536, fault=16384, syscall=262144, irq=262144),
        original_writable_symbols=unchanged_symbols, complete_RX_below_original_data_base=True,
        legacy_claim_retained=True, legacy_claim_retyped=False, current_root=s['pml4'],
        request_words=request_words(s, variant), request_sha256=sha(wanted), transports=transfers,
        request_materialization_hex=prepared.hex(), original_BSS_zero_initialization_retained=True,
        loader_retirement_success_guard_hex=guard.hex(), completion_store_hex=done.hex(),
        unconditional_stop_hex=jump.hex(), stops_before_legacy_anonymous_or_user_consumers=True,
        new_resident_bytes=s['__kernel_end'] - old['__kernel_end'], resident_margin=0x5de000 - s['__kernel_end'])


def pair_transport_binding(executable, base, physical, lease_bound):
    s = physical['symbols']; old = base['physical_binding']['symbols']
    roots = []
    occupied = [(row['name'], row['start'], row['end'] - row['start']) for row in physical['resident_roots']]
    occupied += [('claim', s['workspace_claim_control'], 24640)]
    occupied += [(row['name'], row['address'], row['bytes']) for row in lease_bound['roots']]
    for name, symbol, address, size in ROOT_LAYOUT:
        assert s[symbol] == address and s[symbol + '_end'] == address + size
        assert old['__kernel_end'] <= address < address + size <= END <= 0x5de000
        for other, begin, extent in occupied:
            assert address + size <= begin or begin + extent <= address, (name, other)
        occupied.append((name, address, size)); roots.append(dict(name=name, symbol=symbol, address=address, bytes=size))
    assert s['__kernel_end'] == END
    images = [image_elf(Path(executable[key]['path']).read_bytes()) for key in ('linked', 'image')]
    chunks = []
    def exact(address, body, label):
        assert body
        for image in images: assert section_bytes(image, address, len(body)) == body, label
        chunks.append(dict(address=address, bytes=len(body), hex=body.hex(), label=label))
        return address + len(body)
    def relative(address, opcode, destination, tail=b''):
        size = len(opcode) + 4 + len(tail)
        return opcode + struct.pack('<i', destination - address - size) + tail
    def branch(site, following, destination, name):
        size = following - site
        if size == 2:
            delta = destination - following; assert -128 <= delta < 128
            body = b'\x75' + struct.pack('<b', delta)
        else:
            assert size == 6
            body = b'\x0f\x85' + struct.pack('<i', destination - following)
        exact(site, body, name)
    assert exact(s['task_pair_bootstrap_begin'], b'\x48\x85\xc0', 'successful lease required') == s['task_pair_bootstrap_lease_guard']
    branch(s['task_pair_bootstrap_lease_guard'], s['task_pair_bootstrap_init_arguments'], s['halt_forever'], 'lease failure stops')
    entries = []
    for role, symbol, first, first_bytes, second, second_bytes, result_at, calls_at in (
        ('init', EXPORTS[0], 'task_pair_bootstrap_work', 53504, 'task_pair_bootstrap_pair', 49408, 0, 16),
        ('validate', EXPORTS[1], 'task_pair_bootstrap_pair', 49408, 'task_pair_bootstrap_work', 53504, 8, 24)):
        stem = 'task_pair_bootstrap_' + role
        start = cursor = s[stem + '_arguments']
        pieces = []
        for opcode, destination in ((b'\x48\x8d\x3d', s['boot_work']),):
            part = relative(cursor, opcode, destination); pieces.append(part); cursor += len(part)
        part = b'\xbe' + struct.pack('<I', 16384); pieces.append(part); cursor += len(part)
        part = relative(cursor, b'\x48\x8d\x15', s[first]); pieces.append(part); cursor += len(part)
        part = b'\xb9' + struct.pack('<I', first_bytes); pieces.append(part); cursor += len(part)
        part = relative(cursor, b'\x4c\x8d\x05', s[second]); pieces.append(part); cursor += len(part)
        part = b'\x41\xb9' + struct.pack('<I', second_bytes); pieces.append(part); cursor += len(part)
        assert exact(start, b''.join(pieces), role + ' complete six-word arguments') == s[stem + '_mark'] == cursor
        mark = relative(cursor, b'\x48\xc7\x05', s['task_pair_bootstrap_results'] + calls_at, struct.pack('<I', 1))
        assert exact(cursor, mark, role + ' call observation') == s[stem + '_call']
        call = relative(s[stem + '_call'], b'\xe8', s[symbol])
        assert exact(s[stem + '_call'], call, role + ' original native call') == s[stem + '_return']
        returned = relative(s[stem + '_return'], b'\x48\x89\x05', s['task_pair_bootstrap_results'] + result_at)
        end = exact(s[stem + '_return'], returned, role + ' full-u64 return')
        if role == 'init':
            assert exact(end, b'\x48\x85\xc0', 'nonzero init must skip validation') == s['task_pair_bootstrap_init_guard']
            branch(s['task_pair_bootstrap_init_guard'], s['task_pair_bootstrap_validate_arguments'], s['task_pair_bootstrap_finish'], 'init refusal skips validation')
        else: assert end == s['task_pair_bootstrap_finish']
        entries.append(dict(role=role, export=symbol, arguments=[s['boot_work'], 16384, s[first], first_bytes, s[second], second_bytes],
            call_site=s[stem + '_call'], full_return_bytes=8, pointer_views_resident_and_disjoint=True))
    finish = s['task_pair_bootstrap_finish']
    done = relative(finish, b'\x48\xc7\x05', s['task_pair_bootstrap_results'] + 32, struct.pack('<I', 1))
    assert exact(finish, done, 'completion observation') == s['task_pair_bootstrap_stop_site']
    stop = s['task_pair_bootstrap_stop_site']
    jump = relative(stop, b'\xe9', s['task_pair_domain_begin'])
    assert exact(stop, jump, 'stop before legacy consumers') == s['task_pair_bootstrap_transport_end']
    assert s['task_pair_bootstrap_transport_end'] == s['task_pair_domain_begin']
    chunks.sort(key=lambda row: row['address'])
    assert chunks[0]['address'] == s['task_pair_bootstrap_begin']
    assert all(a['address'] + a['bytes'] == b['address'] for a, b in zip(chunks, chunks[1:]))
    for image in images:
        bss = image['sections']['.bss']; assert bss['type'] == 8
        assert bss['address'] <= ROOT_LAYOUT[0][2] and ROOT_LAYOUT[-1][2] + 40 <= bss['address'] + bss['size']
        for segment in image['segments']:
            if segment['type'] == 1 and segment['flags'] & 2:
                assert segment['physical'] + segment['file_bytes'] <= ROOT_LAYOUT[0][2]
    return dict(roots=roots, resident_end=END, resident_margin=0x5de000-END,
        six_word_calls=entries, complete_transport_chunks=chunks,
        complete_new_transport_bytes=sum(row['bytes'] for row in chunks),
        original_claim_type='HKUSR001', original_claim_retyped=False,
        metadata_pair_type='HKDPAIR1', metadata_domain_type='HKDDOM01',
        metadata_candidates_are_uncommitted=True, physical_page_writes=0, live_grants=0,
        legacy_staged_page_overlap_requires_future_handoff=True,
        original_roots_and_fixed_stacks_excluded=True, legacy_consumers_stopped=True)


def domain_transport_binding(executable, base, physical, lease_bound, pair_bound):
    s = physical['symbols']; old = base['physical_binding']['symbols']
    occupied = [(r['name'], r['start'], r['end'] - r['start']) for r in physical['resident_roots']]
    occupied += [('claim', s['workspace_claim_control'], 24640)]
    occupied += [(r['name'], r['address'], r['bytes']) for r in lease_bound['roots'] + pair_bound['roots']]
    roots = []
    for name, symbol, address, size in DOMAIN_ROOT_LAYOUT:
        assert s[symbol] == address and s[symbol + '_end'] == address + size
        assert old['__kernel_end'] <= address < address + size <= END <= 0x5de000
        for other, begin, extent in occupied:
            assert address + size <= begin or begin + extent <= address, (name, other)
        occupied.append((name, address, size)); roots.append(dict(name=name, symbol=symbol, address=address, bytes=size))
    assert s['__kernel_end'] == END
    images = [image_elf(Path(executable[k]['path']).read_bytes()) for k in ('linked', 'image')]
    chunks = []
    def exact(address, body, label):
        assert body
        for image in images: assert section_bytes(image, address, len(body)) == body, label
        chunks.append(dict(address=address, bytes=len(body), hex=body.hex(), label=label))
        return address + len(body)
    def relative(address, opcode, destination, tail=b''):
        return opcode + struct.pack('<i', destination - address - len(opcode) - 4 - len(tail)) + tail
    assert exact(s['task_pair_domain_begin'], b'\x48\x85\xc0', 'full-u64 pair result guard') == s['task_pair_domain_pair_guard']
    guard, following = s['task_pair_domain_pair_guard'], s['task_pair_domain_prepare']
    if following - guard == 2:
        branch = b'\x75' + struct.pack('<b', s['halt_forever'] - following)
    else:
        assert following - guard == 6
        branch = relative(guard, b'\x0f\x85', s['halt_forever'])
    assert exact(guard, branch, 'init or validate refusal skips outer') == following
    prepared = bytearray()
    for index, value in enumerate(domain_request_words(s)):
        prepared += b'\x48\xb8' + struct.pack('<Q', value)
        site = following + len(prepared)
        prepared += relative(site, b'\x48\x89\x05', s['task_pair_domain_arena'] + index * 8)
    assert len(prepared) == 136
    assert exact(following, prepared, 'complete request from same ELF symbols') == s['task_pair_domain_arguments']
    cursor = s['task_pair_domain_arguments']; arguments = bytearray()
    for opcode, destination, length_opcode, size in (
        (b'\x48\x8d\x3d', s['boot_work'], b'\xbe', 16384),
        (b'\x48\x8d\x15', s['task_pair_bootstrap_pair'], b'\xb9', 49408),
        (b'\x4c\x8d\x05', s['task_pair_domain_arena'], b'\x41\xb9', 389120)):
        part = relative(cursor + len(arguments), opcode, destination)
        arguments += part + length_opcode + struct.pack('<I', size)
    assert exact(cursor, arguments, 'complete six-word domain arguments') == s['task_pair_domain_mark']
    mark = s['task_pair_domain_mark']
    assert exact(mark, relative(mark, b'\x48\xc7\x05', s['task_pair_domain_results'] + 8, struct.pack('<I', 1)),
        'actual call observation') == s['task_pair_domain_call']
    call = s['task_pair_domain_call']
    assert exact(call, relative(call, b'\xe8', s[DOMAIN_EXPORT]), 'exact ordinary outer call') == s['task_pair_domain_return']
    returned = s['task_pair_domain_return']
    assert exact(returned, relative(returned, b'\x48\x89\x05', s['task_pair_domain_results']),
        'full-u64 actual return') == s['task_pair_domain_finish']
    done = s['task_pair_domain_finish']
    assert exact(done, relative(done, b'\x48\xc7\x05', s['task_pair_domain_results'] + 16, struct.pack('<I', 1)),
        'completion observation') == s['task_pair_domain_stop']
    stop = s['task_pair_domain_stop']
    assert exact(stop, relative(stop, b'\xe9', s['task_pair_image_plan_begin']), 'stop before legacy consumers') == s['task_pair_domain_transport_end']
    assert s['task_pair_domain_transport_end'] == s['task_pair_image_plan_begin']
    assert all(a['address'] + a['bytes'] == b['address'] for a, b in zip(chunks, chunks[1:]))
    for image in images:
        bss = image['sections']['.bss']
        assert bss['type'] == 8 and bss['address'] <= DOMAIN_ROOT_LAYOUT[0][2]
        assert DOMAIN_ROOT_LAYOUT[-1][2] + 24 <= bss['address'] + bss['size']
        for segment in image['segments']:
            if segment['type'] == 1 and segment['flags'] & 2:
                assert segment['physical'] + segment['file_bytes'] <= DOMAIN_ROOT_LAYOUT[0][2]
    return dict(roots=roots, resident_end=END, resident_margin=0x5de000-END,
        request_words=domain_request_words(s), request_bytes=64,
        request_sha256=sha(struct.pack('<8Q', *domain_request_words(s))),
        six_word_arguments=[s['boot_work'], 16384, s['task_pair_bootstrap_pair'], 49408, s['task_pair_domain_arena'], 389120],
        complete_transport_chunks=chunks, complete_new_transport_bytes=sum(c['bytes'] for c in chunks),
        original_roots_and_four_stacks_excluded=True, no_RSP_instruction_added=True,
        pair_and_request_derived_from_same_live_image=True, legacy_claim_type='HKUSR001',
        original_claim_retyped=False, metadata_candidates_are_uncommitted=True,
        physical_page_writes=0, live_grants=0, page_initialization_qualified=False,
        VFS_tail_initialized=False, legacy_consumers_stopped=True)


def plan_transport_binding(executable,base,physical,lease_bound,pair_bound,domain_bound):
 s=physical['symbols'];occupied=[(r['name'],r['start'],r['end']-r['start']) for r in physical['resident_roots']]
 occupied.append(('claim',s['workspace_claim_control'],24640))
 occupied.extend((r['name'],r['address'],r['bytes']) for r in lease_bound['roots']+pair_bound['roots']+domain_bound['roots'])
 roots=[]
 for name,symbol,address,size in PLAN_ROOT_LAYOUT:
  assert s[symbol]==address and s[symbol+'_end']==address+size
  assert base['physical_binding']['symbols']['__kernel_end']<=address<address+size<=END<=0x5de000
  for other,begin,extent in occupied:assert address+size<=begin or begin+extent<=address,(name,other)
  occupied.append((name,address,size));roots.append(dict(name=name,symbol=symbol,address=address,bytes=size))
 images=[image_elf(Path(executable[k]['path']).read_bytes()) for k in ('linked','image')];chunks=[]
 def exact(address,body,label):
  for image in images:assert section_bytes(image,address,len(body))==body,label
  chunks.append(dict(address=address,bytes=len(body),hex=body.hex(),label=label));return address+len(body)
 def relative(address,opcode,target,tail=b''):return opcode+struct.pack('<i',target-address-len(opcode)-4-len(tail))+tail
 assert exact(s['task_pair_image_plan_begin'],b'\x48\x85\xc0','full-u64 domain status guard')==s['task_pair_image_plan_domain_guard']
 start,after=s['task_pair_image_plan_domain_guard'],s['task_pair_image_plan_arguments']
 if after-start==2:guard=b'\x75'+struct.pack('<b',s['halt_forever']-after)
 else:
  assert after-start==6;guard=relative(start,b'\x0f\x85',s['halt_forever'])
 assert exact(start,guard,'domain refusal skips planner')==after
 arguments=bytearray()
 for op,target,lengthop,size in ((b'\x48\x8d\x3d',s['user_memory_work'],b'\xbe',256),
  (b'\x48\x8d\x15',s['task_pair_bootstrap_pair'],b'\xb9',49408),(b'\x4c\x8d\x05',s['task_pair_image_plan'],b'\x41\xb9',1024)):
  arguments+=relative(after+len(arguments),op,target)+lengthop+struct.pack('<I',size)
 assert exact(after,arguments,'genuine three roots in six ABI words')==s['task_pair_image_plan_mark']
 start=s['task_pair_image_plan_mark']
 assert exact(start,relative(start,b'\x48\xc7\x05',s['task_pair_image_plan_results']+8,struct.pack('<I',1)),'call observation')==s['task_pair_image_plan_call']
 start=s['task_pair_image_plan_call']
 assert exact(start,relative(start,b'\xe8',s[PLAN_EXPORT]),'exact ordinary planner')==s['task_pair_image_plan_return']
 start=s['task_pair_image_plan_return']
 assert exact(start,relative(start,b'\x48\x89\x05',s['task_pair_image_plan_results']),'complete u64 result')==s['task_pair_image_plan_finish']
 start=s['task_pair_image_plan_finish']
 assert exact(start,relative(start,b'\x48\xc7\x05',s['task_pair_image_plan_results']+16,struct.pack('<I',1)),'completion observation')==s['task_pair_image_plan_stop']
 start=s['task_pair_image_plan_stop']
 assert exact(start,relative(start,b'\xe9',s['task_pair_image_snapshot_begin']),'stop before physical handoff')==s['task_pair_image_plan_transport_end']
 assert s['task_pair_image_plan_transport_end']==s['task_pair_image_snapshot_begin']
 assert all(a['address']+a['bytes']==b['address'] for a,b in zip(chunks,chunks[1:]))
 for image in images:
  bss=image['sections']['.bss'];assert bss['type']==8 and bss['address']<=PLAN_ROOT_LAYOUT[0][2]
  assert PLAN_ROOT_LAYOUT[-1][2]+24<=bss['address']+bss['size']
  for segment in image['segments']:
   if segment['type']==1 and segment['flags']&2:assert segment['physical']+segment['file_bytes']<=PLAN_ROOT_LAYOUT[0][2]
 return dict(roots=roots,resident_end=END,resident_margin=0x5de000-END,
  six_word_arguments=[s['user_memory_work'],256,s['task_pair_bootstrap_pair'],49408,s['task_pair_image_plan'],1024],
  complete_transport_chunks=chunks,complete_new_transport_bytes=sum(c['bytes'] for c in chunks),
  no_RSP_instruction_added=True,legacy_claim_type='HKUSR001',legacy_claim_retyped=False,
  physical_page_writes=0,live_grants=0,ownership_handoff_qualified=False,physical_copy_executed=False)

def derived_image_snapshot_complete():
 return True

if __name__=='__main__':main()
