#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bounded raw x86-64 FIONREAD observations on pinned Linux.

No expected result is serialized into the collector. A read-only alias observes
all controlled bytes without changing the target mappings after the syscall.
Fault-byte masks are observations, not an assumed generic prefix-copy policy.
"""
from __future__ import annotations
import argparse,gzip,hashlib,json,shutil,stat,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
PAGE,LOW,HIGH=4096,0x40210000,0x140210000
U64,SIGNED_MAX,FIONREAD=(1<<64)-1,(1<<63)-1,0x541b
INPUT_BYTES=104
SOURCE=Path(__file__).resolve().parent/'linux_reference/owned_fionread_init.c'
LOCKED=SOURCE.parent/'fionread_locked'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def pattern():return bytes((0xa5+29*i)&255 for i in range(3*PAGE))
def row(label,**kw):
 r=dict(label=label,nr=16,kind=0,fd_high=0,command=FIONREAD,base=LOW,pointer=LOW+128,
  rights=[3,3,3],size=64,cursor=7,flags=0,scope='selected-regular-file-fionread')
 r.update(kw)
 if r.pop('diagnostic',False):
  at=r['pointer']-r['base'];word=0x12345678;original=pattern()
  while any(0<=at+i<len(original) and original[at+i]==(word>>(8*i))&255 for i in range(4)):
   word=(word+0x01010101)&0xffffffff
  r['cursor']=r['size']+(1<<32)-word;r['all_target_result_bytes_distinct']=True
 return r
def cases():
 for base in (LOW,HIGH):
  for offset in (0,1,2,3,7,63,PAGE-4,PAGE-3,PAGE-2,PAGE-1,PAGE,2*PAGE-1,3*PAGE-4):
   yield row('writable-'+hex(base)+'-'+str(offset),base=base,pointer=base+offset)
  for left in (3,1,0,4):
   for right in (3,1,0,4):
    for prefix in (1,2,3):
     yield row('split-'+hex(base)+'-'+str(left)+'-'+str(right)+'-'+str(prefix),base=base,
      pointer=base+PAGE-prefix,rights=[left,right,3],diagnostic=True)
  for page in range(3):
   for rights in (1,0,4):
    modes=[3,3,3];modes[page]=rights
    yield row('page-'+hex(base)+'-'+str(page)+'-'+str(rights),base=base,
     pointer=base+page*PAGE+128,rights=modes,diagnostic=True)
  for delta in (-4,-3,-2,-1,3*PAGE-3,3*PAGE-2,3*PAGE-1,3*PAGE):
   yield row('guard-'+hex(base)+'-'+str(delta),base=base,pointer=base+delta,diagnostic=True)
 for size in (0,8,4096):
  for cursor in sorted({0,1,size,max(size-1,0),size+1,size+37,(1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<32)+size+1,SIGNED_MAX}):
   yield row('signed32-size-'+str(size)+'-cursor-'+str(cursor),size=size,cursor=cursor)
 for kind in (0,1,2):
  for flags in (0,0x400,0x800,0xc00):
   yield row('access-'+str(kind)+'-flags-'+str(flags),kind=kind,flags=flags,cursor=65)
 for kind in (3,4):
  for command in (FIONREAD,0,0x1234,(1<<32)|FIONREAD):
   for pointer in (LOW+128,0,U64):
    yield row('badfd-'+str(kind)+'-cmd-'+str(command)+'-ptr-'+str(pointer),kind=kind,
     command=command,pointer=pointer,scope='descriptor-error-precedence')
 for command in (0,0x1234,0xffffffff,(1<<32)|0x1234):
  for pointer in (LOW+128,0,U64):
   yield row('unknown-cmd-'+str(command)+'-ptr-'+str(pointer),command=command,pointer=pointer,
    scope='linux-unknown-command-outside-selected-fionread')
 for command in (FIONREAD,(1<<32)|FIONREAD,(1<<63)|FIONREAD,0xffffffff00000000|FIONREAD):
  for high in (0,1<<32,1<<63,0xffffffff00000000):
   yield row('low32-cmd-'+str(command)+'-fd-high-'+str(high),command=command,fd_high=high)
 for nr in ((1<<32)|16,(1<<63)|16,0xffffffff00000000|16):
  yield row('low32-syscall-'+str(nr),nr=nr)
 for pointer in (0,1,PAGE-2,LOW+(1<<32)+128,1<<47,(1<<63)-1,1<<63,U64-3,U64,0xffff800000000000):
  yield row('raw-pointer-'+hex(pointer),pointer=pointer)
 yield row('bad-pointer-after-eof',cursor=100,pointer=0)
 yield row('bad-pointer-at-eof',cursor=64,pointer=0)
 yield row('bad-pointer-empty-file',size=0,cursor=0,pointer=0)
def encode(rows):
 raw=bytearray(struct.pack('<8s4Q',b'FNRREQ01',1,len(rows),INPUT_BYTES,0))
 for r in rows:
  values=[r['nr'],r['kind'],r['fd_high'],r['command'],r['pointer'],r['base'],*r['rights'],r['size'],r['cursor'],r['flags'],0]
  raw+=struct.pack('<13Q',*values)
 assert len(raw)==40+len(rows)*INPUT_BYTES
 return bytes(raw)
def control(r):
 if r['kind'] in (3,4):return -9
 if r['command']&0xffffffff!=FIONREAD:return -25
 at=r['pointer']-r['base']
 writable=0<=at and at+4<=3*PAGE and all(r['rights'][(at+i)//PAGE]==3 for i in range(4))
 return 0 if writable else -14
def newc(entries):
 raw=bytearray()
 for ino,(name,mode,data,major,minor) in enumerate(entries+[('TRAILER!!!',0,b'',0,0)],1):
  name=name.encode()+b'\0';fields=(ino,mode,0,0,2 if stat.S_ISDIR(mode) else 1,0,len(data),0,0,major,minor,len(name),0)
  raw+=b'070701'+b''.join(f'{n:08x}'.encode() for n in fields)+name
  raw+=bytes(-len(raw)%4)+data;raw+=bytes(-len(raw)%4)
 return bytes(raw+bytes(-len(raw)%512))
def decode(raw,rows):
 assert raw[:8]==b'FNROBS01' and struct.unpack_from('<6Q',raw,8)==(1,len(rows),INPUT_BYTES,3*PAGE,144,390)
 uts=raw[56:446];uname={n:uts[i*65:(i+1)*65].split(b'\0',1)[0].decode() for i,n in enumerate(('sysname','nodename','release','version','machine','domainname'))}
 at=446;results=[];mismatches=[];before=pattern()
 for index,r in enumerate(rows):
  v=struct.unpack_from('<28Q',raw,at);at+=224
  assert v[:13]==(index,r['nr'],r['kind'],r['fd_high'],r['command'],r['pointer'],r['base'],*r['rights'],r['size'],r['cursor'],r['flags'])
  assert v[24:28]==(0x01021994,r['size'],3*PAGE,144)
  stat_before,stat_after=raw[at:at+144],raw[at+144:at+288];at+=288
  memory=raw[at:at+3*PAGE];at+=3*PAGE;content=raw[at:at+v[25]];at+=v[25]
  result=v[13] if v[13]<(1<<63) else v[13]-(1<<64);expected=control(r)
  word=struct.pack('<I',(r['size']-r['cursor'])&0xffffffff);pointer=r['pointer']-r['base']
  changed=[i for i,(a,b) in enumerate(zip(before,memory,strict=True)) if a!=b]
  requested_changes=all(pointer<=i<pointer+4 and memory[i]==word[i-pointer] for i in changed)
  mask=sum(1<<(i-pointer) for i in changed) if requested_changes else None
  if result==0:
   wanted=bytearray(before);wanted[pointer:pointer+4]=word;memory_policy=memory==wanted
  elif result in (-9,-25):memory_policy=memory==before
  else:memory_policy=requested_changes
  mode=0 if r['kind']==1 else 1 if r['kind']==2 else 2
  checks=dict(result=result==expected,memory_outside_result_and_value=requested_changes,memory_policy=memory_policy,
   file=content==bytes((97+13*i)&255 for i in range(r['size'])),file_stat=stat_before==stat_after,
   shared_cursor=v[16]==v[17]==r['cursor'],control_cursor=v[18]==v[19]==r['size'],
   ofd_flags=v[20]==v[21],descriptor_flags=v[22]==v[23],access_mode=v[20]&3==mode,
   requested_status_flags=v[20]&0xc00==r['flags'])
  observed=struct.unpack_from('<i',memory,pointer)[0] if 0<=pointer<=3*PAGE-4 else None
  signed_word=struct.unpack('<i',word)[0]
  result_row=dict(index=index,label=r['label'],status='PASS' if all(checks.values()) else 'FAIL',
   result=result,expected_result=expected,expected_signed32_value=signed_word,observed_signed32_value=observed,
   raw_command=r['command'],raw_pointer=r['pointer'],raw_fd=v[14],comparison_scope=r['scope'],
   file_cursor_before=v[16],file_cursor_after=v[17],control_cursor_before=v[18],control_cursor_after=v[19],
   ofd_flags_before=v[20],ofd_flags_after=v[21],descriptor_flags_before=v[22],descriptor_flags_after=v[23],
   complete_stat_before_sha256=sha(stat_before),complete_stat_after_sha256=sha(stat_after),
   changed_byte_offsets=changed,changed_result_byte_mask=mask,
   all_controlled_result_bytes_distinct=all(not 0<=pointer+i<len(before) or before[pointer+i]!=word[i] for i in range(4)),
   fault_write_policy='observed-only-no-prefix-assumption' if result==-14 else None,
   memory_sha256=sha(memory),file_sha256=sha(content),complete_memory_bytes_compared=3*PAGE,checks=checks)
  results.append(result_row)
  if result_row['status']!='PASS':mismatches.append(result_row)
 assert raw[at:]==b'FNREND01'
 return dict(status='PASS' if not mismatches else 'FAIL',kernel=uname,calls=len(rows),rows=results,mismatches=mismatches,
  complete_memory_bytes_compared=len(rows)*3*PAGE,complete_stat_bytes_compared=len(rows)*288,
  fault_calls=sum(r['result']==-14 for r in results),fault_calls_with_changed_bytes=sum(r['result']==-14 and bool(r['changed_byte_offsets']) for r in results),
  expected_results_in_collector_input=False,fault_partial_write_rule_assumed=False)
def verify_sources():
 identity_record=json.loads((LOCKED/'identity.json').read_bytes())
 assert identity_record['version']=='7.3.4' and identity_record['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
 trees={p.stem:json.loads(p.read_bytes()) for p in (LOCKED/'git').glob('*.json')}
 assert len(trees)==8
 for name,item in trees.items():
  if name=='commit':continue
  assert item['truncated'] is False
  ordered=sorted(item['tree'],key=lambda r:(r['path']+('/' if r['type']=='tree' else '')).encode())
  body=b''.join(r['mode'].lstrip('0').encode()+b' '+r['path'].encode()+b'\0'+bytes.fromhex(r['sha']) for r in ordered)
  assert hashlib.sha1(b'tree '+str(len(body)).encode()+b'\0'+body).hexdigest()==item['sha']
 assert trees['commit']['sha']==identity_record['commit'] and trees['commit']['tree']['sha']==trees['root']['sha']==identity_record['tree']
 for row in identity_record['files']:
  raw=(LOCKED/row['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
  assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob_sha1']
  current=trees['root'];parts=row['path'].split('/')
  for i,part in enumerate(parts):
   entry=next(e for e in current['tree'] if e['path']==part)
   if i<len(parts)-1:current=next(d for k,d in trees.items() if k!='commit' and d['sha']==entry['sha'])
  assert entry['sha']==row['git_blob_sha1']
 return identity_record
def run(command,output,label,*,input=None,timeout=40):
 process=subprocess.run(list(map(str,command)),input=input,capture_output=True,timeout=timeout)
 (output/(label+'.stdout')).write_bytes(process.stdout);(output/(label+'.stderr')).write_bytes(process.stderr)
 return process,dict(argv=list(map(str,command)),returncode=process.returncode,
  stdout=identity(output/(label+'.stdout')),stderr=identity(output/(label+'.stderr')))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ('repository','kernel-build','qemu','qemu-binary','output'):p.add_argument('--'+name,type=Path,required=True)
 p.add_argument('--host-only',action='store_true',help='Development-only collector observation; never pinned qualification')
 a=p.parse_args()
 for key,value in vars(a).items():
  if isinstance(value,Path):setattr(a,key,value.resolve())
 out=a.output;out.mkdir(parents=True,exist_ok=False)
 report=dict(schema='heptakernel.linux-owned-fionread-reference.v1',status='FAIL',runtime_qualified=False,
  heptakernel_guest_executions=0,native_hia_calls=0,target_linux_release='7.3.4',full_linux_acceptance='HOLD',
  selected_pinned_reference_controls_qualified=False,commands=[],campaigns={},development_host_only=a.host_only,
  reviewed_repository_parent='b25e2e27158e0a6562ff305226f26a9e960b1e18',
  scope='Selected raw x86-64 regular-file FIONREAD semantics, including observed four-byte fault stores; no whole-kernel parity.',
  resident_policy_difference='Unknown Linux ioctl returns ENOTTY; the existing bounded HeptaKernel dispatcher returns EOPNOTSUPP outside its selected FIONREAD command. This reference does not erase that difference.',
  reference_kernel_archive=dict(path='validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz',
   git_blob_sha1='b1a500d98396bc0ca04055c5284c32faa68cc2bc',sha256='6090a23d5659bef005eaac30489f46fc91bd9f25ed196ab94635cd8f0749bec3'))
 def checkpoint():save(out/'report.json',report)
 try:
  lock_path=a.repository/'compatibility/linux-shmem-reference-lock.json';lock=json.loads(lock_path.read_bytes())
  kernel=a.kernel_build/'arch/x86/boot/bzImage';config=a.kernel_build/'.config';build_report=a.kernel_build/'reference-build-report.json'
  built=json.loads(build_report.read_bytes())
  assert identity(kernel)['sha256']==lock['bzImage_sha256']==built['bzImage']['sha256']
  assert identity(config)['sha256']==lock['configuration_sha256']==built['resolved_config_sha256']
  assert built['status']=='PASS' and built['kernel_release']==lock['kernel_release']=='7.3.4'
  sources=[Path(__file__).resolve(),SOURCE,lock_path,*sorted(p for p in LOCKED.rglob('*') if p.is_file())]
  provenance=verify_sources();report['source_inputs']={}
  for index,path in enumerate(sources):
   record=identity(path);snapshot=out/'sources'/f'{index:02d}-{path.name}';snapshot.parent.mkdir(exist_ok=True)
   snapshot.write_bytes(path.read_bytes());record['snapshot']=identity(snapshot);report['source_inputs'][str(path)]=record
  tools={name:identity(Path(shutil.which(name))) for name in ('gcc','nm','readelf')}
  tools.update(python=identity(Path(sys.executable)),qemu=identity(a.qemu),qemu_binary=identity(a.qemu_binary))
  assert tools['qemu_binary']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
  report.update(tools=tools,reference_kernel=identity(kernel),reference_configuration=identity(config),
   reference_build_report=identity(build_report),reference_sources=provenance,
   source_git_trees_recomputed=7,source_git_blobs_recomputed=3)
  version,command=run([a.qemu,'--version'],out,'qemu-version');report['commands'].append(command)
  assert version.returncode==0 and b'10.0.13' in version.stdout
  init=out/'init';argv=[tools['gcc']['path'],'-std=c11','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector',
   '-fno-tree-loop-distribute-patterns','-fno-strict-aliasing','-fno-pie','-no-pie','-nostdlib','-static',
   '-Wl,--build-id=none','-Wl,-e,_start',SOURCE,'-o',init]
  compiled,command=run(argv,out,'compile');report['commands'].append(command);assert compiled.returncode==0,compiled.stderr
  undefined,command=run([tools['nm']['path'],'-u',init],out,'undefined');report['commands'].append(command)
  assert undefined.returncode==0 and not undefined.stdout.strip()
  headers,command=run([tools['readelf']['path'],'-l',init],out,'program-headers');report['commands'].append(command)
  assert headers.returncode==0 and b'INTERP' not in headers.stdout
  rows=list(cases());assert 0<len(rows)<=512 and len({r['label'] for r in rows})==len(rows)
  payload=encode(rows);(out/'cases.bin').write_bytes(payload)
  save(out/'authored-controls.json',[dict(r,expected_result=control(r),expected_signed32=struct.unpack('<i',struct.pack('<I',(r['size']-r['cursor'])&0xffffffff))[0]) for r in rows])
  entries=[(name,stat.S_IFDIR|0o755,b'',0,0) for name in ('dev','proc')]
  entries += [('dev/console',stat.S_IFCHR|0o600,b'',5,1),('init',stat.S_IFREG|0o755,init.read_bytes(),0,0),('cases.bin',stat.S_IFREG|0o400,payload,0,0)]
  initrd=out/'initramfs.cpio.gz';initrd.write_bytes(gzip.compress(newc(entries),mtime=0))
  report.update(init=identity(init),inputs=identity(out/'cases.bin'),authored_controls=identity(out/'authored-controls.json'),
   initramfs=identity(initrd),all_inputs_frozen_monotonic_ns=time.monotonic_ns(),expected_results_in_guest_inputs=False,
   source_compilation_and_inputs_before_any_probe=True,controls=len(rows),
   collector_observation='All three target backing pages through a separate read-only shared alias; no target remapping or protection change after ioctl.',
   shared_cursor_alias_used=True,separate_file_content_descriptor_used=True)
  checkpoint()
  host,command=run([init],out,'host',input=payload);report['commands'].append(command)
  assert host.returncode==0 and b'HEPTAKERNEL_FIONREAD_REFERENCE COMPLETE' in host.stderr
  report['campaigns']['host']=decode(host.stdout,rows)
  report['campaigns']['host'].update(target_kernel_execution=False,qualification_role='Separate host observation, not pinned target evidence.')
  checkpoint()
  if not a.host_only:
   for board in ('pc','q35'):
    records=out/(board+'-records.bin')
    argv=[a.qemu,'-machine',board,'-cpu','qemu64,la57=off','-m','128M','-smp','1','-accel','tcg',
     '-nodefaults','-display','none','-serial','stdio','-monitor','none','-no-reboot',
     '-device','isa-debug-exit,iobase=0xf4,iosize=0x4','-chardev','file,id=records,path='+str(records),
     '-device','isa-debugcon,iobase=0xe8,chardev=records','-kernel',kernel,'-initrd',initrd,
     '-append','console=ttyS0 panic=-1 rdinit=/init no5lvl']
    machine,command=run(argv,out,'linux-'+board,timeout=55);report['commands'].append(command);checkpoint()
    assert machine.returncode==33 and b'HEPTAKERNEL_FIONREAD_REFERENCE COMPLETE' in machine.stdout,(board,machine.returncode)
    result=decode(records.read_bytes(),rows);assert result['kernel']['release']==lock['kernel_release']
    result.update(target_kernel_execution=True,records=identity(records));report['campaigns'][board]=result;checkpoint()
   fields=('result','expected_signed32_value','observed_signed32_value','file_cursor_before','file_cursor_after',
    'ofd_flags_before','ofd_flags_after','descriptor_flags_before','descriptor_flags_after','changed_result_byte_mask','memory_sha256','file_sha256')
   select=lambda name:[{k:r[k] for k in fields} for r in report['campaigns'][name]['rows']]
   assert select('pc')==select('q35'),'Pinned board observations differ'
   report['host_effects_match_pinned_target']=select('host')==select('pc')
   assert all(report['campaigns'][board]['status']=='PASS' for board in ('pc','q35')),'Pinned controls differ'
  for path,row in report['source_inputs'].items():
   assert identity(path)=={k:row[k] for k in ('path','bytes','sha256')} and identity(row['snapshot']['path'])==row['snapshot']
  for row in (*tools.values(),report['reference_kernel'],report['reference_configuration'],report['reference_build_report'],
   report['init'],report['inputs'],report['authored_controls'],report['initramfs']):assert identity(row['path'])==row
  verify_sources()
  report.update(status='PASS' if not a.host_only else 'DEVELOPMENT_OBSERVED',
   selected_pinned_reference_controls_qualified=not a.host_only,all_sources_tools_and_inputs_reread=True,
   pinned_kernel_boots=0 if a.host_only else 2,pinned_kernel_calls=0 if a.host_only else 2*len(rows),
   host_reference_calls=len(rows),complete_memory_bytes_compared=sum(r['complete_memory_bytes_compared'] for r in report['campaigns'].values()))
 except BaseException as error:
  report.update(status='FAIL',selected_pinned_reference_controls_qualified=False,all_sources_tools_and_inputs_reread=False,error=repr(error));raise
 finally:checkpoint()
 print(json.dumps({k:report[k] for k in ('status','controls','pinned_kernel_boots','pinned_kernel_calls','host_reference_calls','complete_memory_bytes_compared')}))
if __name__=='__main__':main()
