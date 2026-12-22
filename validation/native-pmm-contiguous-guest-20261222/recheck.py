#!/usr/bin/env python3
"""Independently read retained PMM guest evidence; never invoke native tools or QEMU."""
from pathlib import Path,PurePosixPath
import argparse,ast,base64,hashlib,json,runpy,stat,struct,sys,tarfile
if sys.flags.optimize or not __debug__:raise SystemExit('Readback requires Python assertions')
EXPECTED_ARCHIVE_SHA256='6d95be0900ac8946c03b640461f19d65ef8c238c129f8c0f5b3e851ef27018b9'
COMMIT='b3f7cc21ade77ce84e8ae1aa5de0d2463bf5fd19'
QEMU_PIN='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
COMPILER_PIN='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def read_json(path):return json.loads(path.read_bytes())
def file_identity(path):
 raw=path.read_bytes();return dict(bytes=len(raw),sha256=sha(raw))
def safe_name(name):
 p=PurePosixPath(name)
 assert name and not p.is_absolute() and '..' not in p.parts and p.as_posix()==name
 return p
def extract(archive,output):
 assert sha(archive.read_bytes())==EXPECTED_ARCHIVE_SHA256
 output.mkdir(parents=True,exist_ok=False)
 with tarfile.open(archive,'r:xz') as stream:
  members=stream.getmembers();names=set();total=0
  assert len(members)<5000
  for member in members:
   safe_name(member.name)
   assert member.isfile() and not member.mode&0o7000 and member.name not in names
   names.add(member.name);total+=member.size
   assert 0<=member.size<=64*1024*1024 and total<64*1024*1024
  for member in members:
   target=output/member.name;target.parent.mkdir(parents=True,exist_ok=True)
   raw=stream.extractfile(member).read();assert len(raw)==member.size
   with target.open('xb') as handle:handle.write(raw)
   target.chmod(member.mode&0o777)
 return len(members),total
def elf_text(path):
 raw=path.read_bytes();assert raw[:4]==b'\x7fELF' and raw[5]==1 and raw[6]==1
 if raw[4]==2:
  shoff=struct.unpack_from('<Q',raw,40)[0]
  width,count,names=struct.unpack_from('<HHH',raw,58);fmt='<IIQQQQIIQQ'
 elif raw[4]==1:
  shoff=struct.unpack_from('<I',raw,32)[0]
  width,count,names=struct.unpack_from('<HHH',raw,46);fmt='<IIIIIIIIII'
 else:raise AssertionError('unknown ELF class')
 assert width==struct.calcsize(fmt) and 0<names<count and shoff+width*count<=len(raw)
 rows=[struct.unpack_from(fmt,raw,shoff+i*width) for i in range(count)]
 string=rows[names];strings=raw[string[4]:string[4]+string[5]]
 assert len(strings)==string[5]
 def name(row):
  assert row[0]<len(strings);end=strings.index(0,row[0])
  return strings[row[0]:end]
 sections=[row for row in rows if name(row)==b'.text'];assert len(sections)==1
 section=sections[0];data=raw[section[4]:section[4]+section[5]]
 assert len(data)==section[5] and data
 return data
def verify_git(root,manifest):
 proof=read_json(root/'publication/git-objects.json');objects={}
 for oid,row in proof['objects'].items():
  raw=base64.b64decode(row['base64'],validate=True)
  assert row['type'] in ('commit','tree')
  digest=hashlib.sha1(row['type'].encode()+b' '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
  assert digest==oid;objects[oid]=(row['type'],raw)
 kind,commit=objects[COMMIT];assert kind=='commit'
 tree=commit.splitlines()[0];assert tree.startswith(b'tree ')
 initial=tree[5:].decode()
 def children(oid):
  kind,raw=objects[oid];assert kind=='tree';result={};offset=0
  while offset<len(raw):
   space=raw.index(b' ',offset);end=raw.index(b'\0',space)
   mode=raw[offset:space].decode();name=raw[space+1:end].decode()
   assert name not in result and len(raw[end+1:end+21])==20
   result[name]=(mode,raw[end+1:end+21].hex());offset=end+21
  assert offset==len(raw);return result
 for name,row in proof['paths'].items():
  safe_name(name);oid=initial;parts=PurePosixPath(name).parts
  for index,part in enumerate(parts):
   mode,oid=children(oid)[part]
   if index<len(parts)-1:assert mode=='40000'
  assert mode in ('100644','100755') and oid==row['git_blob_sha1']
  captured=root/row['capture'];raw=captured.read_bytes()
  assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==oid
  assert file_identity(captured)=={'bytes':row['bytes'],'sha256':row['sha256']}
 assert set(proof['paths'])==set(manifest['source_inputs'])|{'tools/archive_qualified_qemu.py','tools/runtime_build_processes.py'}
 return proof
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--archive',type=Path,default=Path(__file__).with_name('evidence.tar.xz'))
 parser.add_argument('--output',type=Path,required=True)
 parser.add_argument('--qemu-archive',type=Path)
 parser.add_argument('--report',type=Path)
 args=parser.parse_args();root=args.output.resolve()
 members,uncompressed=extract(args.archive.resolve(),root)
 inventory=read_json(root/'MANIFEST.json')
 assert inventory['schema']=='heptakernel.pmm-contiguous-retained-guest-evidence.v2'
 assert inventory['published_commit']==COMMIT and inventory['execution_host']=='ai395'
 entries=inventory['files'];assert len({row['path'] for row in entries})==len(entries)
 actual={path.relative_to(root).as_posix() for path in root.rglob('*') if path.is_file()}
 assert actual=={row['path'] for row in entries}|{'MANIFEST.json'}
 for row in entries:
  safe_name(row['path']);path=root/row['path'];assert not path.is_symlink()
  assert file_identity(path)=={'bytes':row['bytes'],'sha256':row['sha256']}
  assert stat.S_IMODE(path.stat().st_mode)==row['mode']
 proof=verify_git(root,inventory)
 campaign=read_json(root/'campaign/report.json')
 binding=read_json(root/'driver/binding-report.json')
 publication=read_json(root/'driver/published-source-readback.json')
 assert campaign['status']==binding['status']==publication['status']=='PASS'
 assert campaign['source_inputs']==binding['source_inputs_before']==binding['source_inputs_after']
 assert binding['tools_before']==binding['tools_after']
 assert binding['published_commit']==publication['published_commit']==COMMIT
 assert binding['qemu_manifest_reverified_after_execution'] is True
 assert binding['original_workspace_history_included'] is False
 original=inventory['captured_paths']
 extras=inventory['external_captures']
 def resolve(path):
  if path in extras:return root/extras[path]
  for kind in ('campaign','driver'):
   base=Path(original[kind]);target=Path(path)
   if target.is_relative_to(base):return root/kind/target.relative_to(base)
  target=Path(path);repo=Path(original['repo'])
  if target.is_relative_to(repo):
   candidate=root/'campaign/inputs'/target.relative_to(repo)
   assert candidate.is_file();return candidate
  raise AssertionError(('uncaptured file identity',path))
 def identity(row):
  path=resolve(row['path'])
  assert file_identity(path)=={'bytes':row['bytes'],'sha256':row['sha256']},row
  return path
 assert len(campaign['source_inputs'])==len(publication['source_inputs'])==7
 for name,row in campaign['source_inputs'].items():
  identity(row);assert proof['paths'][name]['sha256']==row['sha256']
 for row in publication['source_inputs']:
  assert row['byte_identical_to_published_source'] is True
  saved=proof['paths'][row['path']]
  for key in ('bytes','sha256','git_blob_sha1'):assert row[key]==saved[key]
 assert campaign['compiler']['sha256']==COMPILER_PIN==binding['tools_before']['compiler']['sha256']
 lock=read_json(root/'campaign/inputs/compatibility/hia-toolchain-lock.json')
 assert lock['compiler_sha256']==COMPILER_PIN
 for key,row in binding['tools_before'].items():
  if key not in ('compiler','qemu_binary'):identity(row)
 identity(binding['campaign_report'])
 assert campaign['qemu']==binding['tools_before']['qemu_wrapper']
 commands=[]
 paths=sorted((root/'campaign/commands').glob('*.command.json'))
 assert len(paths)==campaign['retained_command_count']==149
 for index,path in enumerate(paths):
  assert path.name==f'{index:04d}.command.json'
  command=read_json(path);record=read_json(path.with_name(f'{index:04d}.status.json'))
  assert record['status']=='PASS' and record['argv']==command['argv']
  assert record['timeout']==command['timeout']
  identity(record['stdout']);identity(record['stderr'])
  commands.append(record)
 compiler_commands=[r for r in commands if r['argv']==[campaign['compiler']['path']]]
 assert len(compiler_commands)==10
 names=('pmm-contiguous','e820-region','inverted-bitmap-detected','relative-alignment-detected','reserved-release-detected')
 for index,name in enumerate(names):
  first=root/'campaign'/(name+'-1.o');second=root/'campaign'/(name+'-2.o')
  assert first.read_bytes()==second.read_bytes()
  for offset,obj in enumerate((first,second)):
   row=compiler_commands[index*2+offset]
   assert row['returncode']==0 and identity(row['stdout']).read_bytes()==obj.read_bytes()
   assert identity(row['stderr']).read_bytes()==b''
 model=runpy.run_path(str(root/'campaign/inputs/tests/test_pmm_contiguous.py'))
 expected_scenarios={'native':(33,'EC'),'invalid-state-refused':(33,'ER'),
  'inverted-bitmap-detected':(35,'EF'),'relative-alignment-detected':(35,'EF'),
  'reserved-release-detected':(35,'EF'),'physical-corruption-detected':(35,'EF'),
  'stale-reply-detected':(35,'EF')}
 assert len(campaign['cases'])==7 and {r['case'] for r in campaign['cases']}==set(expected_scenarios)
 qemu_commands=[r for r in commands if r['argv'][0]==campaign['qemu']['path'] and '-kernel' in r['argv']]
 assert len(qemu_commands)==14
 used=set();oracle_cases=0;boots=0;calls=0;writes=0;reads=0;negative=0
 for row in campaign['cases']:
  assert row['status']=='PASS'
  assert (row['expected_exit'],row['expected_output'])==expected_scenarios[row['case']]
  bind=row['bindings'];initial=identity(bind['initial']).read_bytes();packed=identity(bind['cases']).read_bytes()
  case_meta=read_json(root/'campaign'/row['case']/'cases.json')
  width=64+len(initial);assert len(initial)==85 and len(packed)==bind['case_count']*width
  state=initial;page_writes=0;page_reads=0
  for index in range(bind['case_count']):
   record=packed[index*width:(index+1)*width];req=record[:32];reply=record[32:56]
   action=struct.unpack_from('<Q',record,56)[0];after=record[64:]
   status,expected_reply,expected_state=model['oracle'](req,bytes([0xA5])*24,state)
   assert reply==expected_reply and after==expected_state
   op=struct.unpack_from('<Q',req)[0];code,address,count=struct.unpack('<3Q',reply)
   assert status==code and action==((1 if op==0 else 2) if status==0 else 0)
   observed=case_meta['observations'][index]
   assert observed==dict(index=index,request=req.hex(),reply=reply.hex(),physical_action=action,
    before_sha256=sha(state),after_sha256=sha(after))
   page_writes+=count if action==1 else 0;page_reads+=count if action==2 else 0
   state=after;oracle_cases+=1
  assert state==initial and page_writes==bind['physical_pages_written']
  assert page_reads==bind['physical_pages_verified']
  assert bind['full_root_bytes']==bind['case_count']*(32+24+len(initial))
  assert bind['guard_bytes']==bind['case_count']*48
  if row['case']=='stale-reply-detected':
   before=packed[3*width:4*width];skipped=packed[4*width:5*width]
   assert before[32:56]==skipped[32:56]==struct.pack('<3Q',4,(1<<64)-1,0)
   assert skipped[32:56]!=bytes([0xA5])*24
  linked=elf_text(identity(bind['linked']));image=elf_text(identity(bind['image']))
  assert linked==image
  spans=[]
  for label,obj in bind['objects'].items():
   original_text=elf_text(identity(obj['object']));offset=obj['linked_text_offset']
   assert len(original_text)==obj['text_bytes'] and sha(original_text)==obj['text_sha256']
   assert offset>=0 and linked[offset:offset+len(original_text)]==original_text
   spans.append((offset,offset+len(original_text)))
   renamed=root/'campaign'/row['case']/('pmm.o' if label=='allocator' else 'e820.o')
   assert elf_text(renamed)==original_text
  spans.sort();assert len(spans)==2 and spans[0][1]<=spans[1][0]
  assert {(m['machine'],m['memory']) for m in row['machines']}=={('pc','32M'),('q35','64M')}
  assert len(row['machines'])==2
  for machine in row['machines']:
   argv=[campaign['qemu']['path'],'-machine',machine['machine'],'-cpu','qemu64','-smp','1',
    '-m',machine['memory'],'-accel','tcg','-display','none','-serial','none','-monitor','none',
    '-no-reboot','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-debugcon','stdio',
    '-global','isa-debugcon.iobase=0xe9','-kernel',bind['image']['path']]
   assert machine['status']=='PASS' and machine['command']==argv
   found=[(i,r) for i,r in enumerate(qemu_commands) if r['argv']==argv]
   assert len(found)==1 and found[0][0] not in used
   i,record=found[0];used.add(i)
   stdout=identity(record['stdout']).read_bytes();stderr=identity(record['stderr']).read_bytes()
   assert record['returncode']==machine['returncode']==row['expected_exit']
   assert stdout==row['expected_output'].encode()==machine['output'].encode()
   assert stderr==machine['stderr'].encode()
   boots+=1
   if row['expected_exit']==33:
    calls+=bind['case_count'];writes+=page_writes;reads+=page_reads
   else:negative+=1
 assert (boots,calls,writes,reads,negative,oracle_cases)==(14,460,506,506,10,1365)
 assert campaign['guest_boots']==boots and campaign['guest_executions'] is True
 assert campaign['completed_positive_allocator_calls']==calls
 assert campaign['positive_physical_page_writes']==writes
 assert campaign['positive_physical_page_verifications']==reads
 assert campaign['negative_control_boots']==negative
 assert campaign['full_linux_acceptance']=='HOLD' and campaign['default_kernel_installed'] is False
 assert campaign['requires_exclusive_pmm_lock'] is True
 status=read_json(root/'driver/guest-campaign.status.json')
 command=read_json(root/'driver/guest-campaign.command.json')
 assert status['status']=='PASS' and status['returncode']==0 and status['argv']==command['argv']
 identity(status['stdout']);identity(status['stderr'])
 original_summary=json.loads(identity(status['stdout']).read_bytes())
 assert original_summary['status']=='PASS' and original_summary['guest_boots']==14
 restore=read_json(root/'tools/restore-report.json');qmanifest=read_json(root/'tools/qemu-manifest.json')
 assert restore['status']=='PASS' and restore['guest_executions']==0
 assert restore['manifest_checked_before_and_after'] is True
 assert restore['source_inputs_before']==restore['source_inputs_after']
 assert qmanifest['qemu_sha256']==QEMU_PIN==restore['qemu_binary']['sha256']
 assert len(qmanifest['files'])==169 and sum(r['bytes'] for r in qmanifest['files'])==85951669
 assert sha((root/'tools/run-qemu').read_bytes())==qmanifest['wrapper_sha256']
 assigned={}
 for node in ast.parse((root/'tools/archive_qualified_qemu.py').read_text()).body:
  if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
   if node.targets[0].id in ('QEMU_SHA256','WRAPPER'):assigned[node.targets[0].id]=ast.literal_eval(node.value)
 assert assigned['QEMU_SHA256']==QEMU_PIN
 assert assigned['WRAPPER'].encode()==(root/'tools/run-qemu').read_bytes()
 assert campaign['qemu_version']==restore['version']==qmanifest['version']
 assert len(restore['commands'])==3 and restore['paused_machine_initializations']==2
 for command in restore['commands']:
  assert command['status']=='PASS' and command['returncode']==0 and command['guest_executions']==0
  identity(command['stdout']);identity(command['stderr'])
  if '--version' in command['argv']:
   assert identity(command['stdout']).read_bytes().decode()==qmanifest['version']
  else:assert '-S' in command['argv'] and '-monitor' in command['argv']
 for name,item in restore['source_inputs_before'].items():
  assert proof['paths'][name]['sha256']==item['sha256']
 reference=read_json(root/'tools/qemu-library-reference.json')
 assert reference['current_version_number']==0
 assert reference['archive_sha256']=='117532b8d9429314ed03f716689abad295965fbf2212a0a463e1b906c9df58d3'
 rehashed=0
 if args.qemu_archive:
  assert file_identity(args.qemu_archive)=={'bytes':reference['archive_bytes'],'sha256':reference['archive_sha256']}
  with tarfile.open(args.qemu_archive,'r:xz') as stream:
   archive_members=stream.getmembers();regular={};all_names=set()
   for member in archive_members:
    safe_name(member.name.rstrip('/'));assert member.name not in all_names
    assert member.isfile() or member.isdir();assert not member.mode&0o7000
    all_names.add(member.name)
    if member.isfile():regular[member.name]=member
   assert len(archive_members)==184
   assert set(regular)=={'runtime/'+r['path'] for r in qmanifest['files']}|{'runtime/run-qemu','runtime/manifest.json'}
   for row in qmanifest['files']:
    member=regular['runtime/'+row['path']];raw=stream.extractfile(member).read()
    assert len(raw)==row['bytes'] and sha(raw)==row['sha256'] and member.mode&0o777==row['mode']
    rehashed+=1
   assert stream.extractfile(regular['runtime/manifest.json']).read()==(root/'tools/qemu-manifest.json').read_bytes()
   assert stream.extractfile(regular['runtime/run-qemu']).read()==(root/'tools/run-qemu').read_bytes()
 result=dict(schema='heptakernel.pmm-contiguous-guest-evidence-readback.v2',status='PASS',
  evidence_archive=file_identity(args.archive),payload_files=len(entries),
  payload_bytes=sum(r['bytes'] for r in entries),archive_members=members,uncompressed_bytes=uncompressed,
  published_commit=COMMIT,verified_published_source_inputs=7,verified_published_tool_inputs=2,
  retained_commands=len(commands),saved_oracle_cases_rechecked=oracle_cases,
  original_qemu_runtime_members_rehashed=rehashed,
  original_execution=dict(host='ai395',guest_boots=boots,completed_positive_allocator_calls=calls,
   physical_page_writes=writes,physical_page_verifications=reads,negative_control_boots=negative),
  new_compiler_invocations=0,new_native_calls=0,new_guest_executions=0,full_linux_acceptance='HOLD')
 if args.report:
  with args.report.open('x') as handle:json.dump(result,handle,sort_keys=True,indent=2);handle.write('\n')
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
