#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two independent privileged admission-control guests; no process/SMP claim."""
from __future__ import annotations
import argparse,importlib,json,math,os,re,socket,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_exit_deactivate_v1 as candidate
import disk_init_fault_controls_guest_evidence as evidence
import runtime103_qmp_binding as qmp
import disk_init_exit_deactivate_v1_trace as traceproof
SCHEMA='heptakernel.exit-deactivate-v1-controls.v1'
SOURCE=ROOT/'tests/fixtures/disk_init_exit_deactivate_v1_controls.S'
LINKER=SOURCE.with_suffix('.ld')
ROOT_BYTES,SAMPLE_BYTES=29280,58640
CASES=[('success',0),('occupied-receipt',17),('stale-cr3-argument',9),
 ('extra-present-slot-511',9),('low-user-bit-missing',9),('high-user-bit-set',9),
 ('terminal-status-mismatch',6),('terminal-number-mismatch',6),('unsupported-pge',6),
 ('interrupts-enabled',16),('extra-absent-accessed-bit',9)]
require,identity,sha,read_receipt,write_json=candidate.require,candidate.identity,candidate.sha,candidate.read_receipt,candidate.write_json

def configure(built):
 global support
 candidate.configure(json.loads(read_receipt(built['baseline']['report'])))
 support=importlib.import_module('disk_init_runtime_support')

def source_inputs(built):
 rows=dict(built['source_inputs'])
 rows.update({str(p):identity(p) for p in (Path(__file__).resolve(),SOURCE,LINKER,Path(qmp.__file__),
  Path(evidence.__file__),Path(support.__file__),Path(candidate.__file__),Path(traceproof.__file__))})
 return dict(sorted(rows.items()))

def artifacts(output):
 return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}

def image_binding(exe,owner):
 parsed=candidate.native.object_elf(read_receipt(owner));text=parsed['sections']['.text']
 require(not any(s['size'] for s in parsed['sections'].values() if s['type'] in (4,9)),'Native imports differ')
 require({n for n,s in parsed['symbols'].items() if s['info']==18 and s['section']==text['index']}=={candidate.EXPORT},'Native exports differ')
 images=[candidate.runtime.elf(read_receipt(exe[k])) for k in ('linked','image')]
 s={n:r['value'] for n,r in images[0]['symbols'].items()};base=s[candidate.EXPORT]-parsed['symbols'][candidate.EXPORT]['value']
 for image in images:
  require(candidate.section_bytes(image,base,len(text['data']))==text['data'],'Whole native text differs')
  require({n:r['value'] for n,r in image['symbols'].items()}==s,'ELF32 symbols differ')
 require(s['receipt']+64-s['pml4']==ROOT_BYTES and s['samples']+SAMPLE_BYTES*len(CASES)==s['done'],'Snapshot geometry differs')
 require(s['stack_top']-s['stack']==65536 and s['__kernel_end']<=0x5df000,'Resident/stack bounds differ')
 return dict(symbols=s,native_text_sha256=sha(text['data']),native_object=owner,root_bytes=ROOT_BYTES,
  sample_bytes=SAMPLE_BYTES,actual_native_objects=1,
  observer=candidate.common.observer_binding(exe['observer']['path'],exe['linked']['path'],exe['image']['path']))

def build_image(output,built,journal):
 tools=built['tools'];obj=output/'controls.o';linked=output/'controls.elf';image=output/'controls32.elf'
 candidate.command(output,'assemble-controls',[tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',SOURCE,'-o',obj],journal)
 owner=built['component']['native_object']
 candidate.command(output,'link-controls',[tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',LINKER,'-o',linked,obj,owner['path']],journal)
 candidate.command(output,'convert-controls',[tools['objcopy']['path'],'-O','elf32-i386',linked,image],journal)
 exe=dict(observer=identity(obj),linked=identity(linked),image=identity(image),linker=identity(LINKER))
 return exe,image_binding(exe,owner)

def argv_for(directory,board,qemu,image,s,fd):
 return [qemu['path'],'-machine',board,'-accel','tcg','-cpu','qemu64','-smp','1','-m','32M',
  '-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot','-kernel',image['path'],
  '-chardev','socket,id=qmp,fd='+str(fd),'-mon','chardev=qmp,mode=control',
  '-d','int,exec,cpu,nochain','-D',str(directory/'hardware.log'),
  '-dfilter','0x%x+1,0x%x+1'%(s[candidate.EXPORT],s['control_return'])]

def run_guest(directory,board,qemu,exe,binding):
 s=binding['symbols'];parent,child=socket.socketpair();argv=argv_for(directory,board,qemu,exe['image'],s,child.fileno())
 record=dict(command=argv,board=board,image=exe['image'],started_monotonic_ns=time.monotonic_ns(),dumps=[])
 write_json(directory/'launch.json',record);proc=monitor=None
 with (directory/'qemu.stdout').open('xb') as out,(directory/'qemu.stderr').open('xb') as err:
  try:
   proc=subprocess.Popen(argv,stdout=out,stderr=err,pass_fds=(child.fileno(),));child.close()
   monitor=support.QMP(parent,directory/'qmp.jsonl');deadline=time.monotonic()+60
   while time.monotonic()<deadline:
    require(proc.poll() is None,'QEMU ended before observation')
    if monitor.physical(s['done'])[0]==int.from_bytes(b'HKXCTL01','little'):break
    time.sleep(.02)
   else:raise AssertionError('Control guest did not complete')
   monitor.command('stop');cpu=monitor.human('info registers');(directory/'cpu-registers.txt').write_bytes(cpu.encode())
   require(monitor.command('query-status')['running'] is False,'Control guest not stopped')
   pic=monitor.human('info pic');(directory/'pic-registers.txt').write_bytes(pic.encode())
   record.update(cpu_registers=identity(directory/'cpu-registers.txt'),pic_registers=identity(directory/'pic-registers.txt'),stopped_monotonic_ns=time.monotonic_ns())
   record['dumps']=[monitor.dump(s['__kernel_start'],s['__kernel_end']-s['__kernel_start'],directory/'kernel.bin')]
   monitor.command('quit');proc.wait(timeout=10);require(proc.returncode==0,'Control QEMU failed')
   record.update(returncode=0,finished_monotonic_ns=time.monotonic_ns())
  finally:
   if proc is not None and proc.poll() is None:proc.kill();proc.wait(timeout=10)
   if monitor is not None:monitor.close()
   else:parent.close();child.close()
   write_json(directory/'machine.json',record)
 return record

def expected_before(raw,s,index):
 require(len(raw)==ROOT_BYTES,'Root extent differs');wanted=bytearray(ROOT_BYTES);words=[0]*3072
 words[0]=s['pdpt']|(3 if index==4 else 7);words[256]=s['pdpt']|(7 if index==5 else 3);words[512]=s['kernel_pd']|7
 for i in range(512):words[1024+i]=(i<<21)|0x83
 if index==3:words[511]=1
 if index==10:words[257]=32
 actual=struct.unpack_from('<3072Q',raw)
 for i,value in enumerate(words):
  mask=(0x60 if 1024<=i<1536 else 0x20) if value&1 else 0
  require(actual[i]&~mask==value,'Initial table differs at '+str(i));words[i]=actual[i]
 struct.pack_into('<3072Q',wanted,0,*words)
 r=s['runtime']-s['pml4'];p=s['process']-s['pml4'];receipt=s['receipt']-s['pml4']
 for off,value in ((16,16),(216,8 if index==6 else 7),(224,60)):struct.pack_into('<Q',wanted,r+off,value)
 struct.pack_into('<4Q',wanted,p,1,7,231 if index==7 else 60,0)
 if index==1:struct.pack_into('<Q',wanted,receipt+8,1)
 require(raw==wanted,'Complete initial roots or padding differ')

def observe(directory,exe,binding,machine):
 s=binding['symbols'];raw=read_receipt(machine['dumps'][0]['file']);start=s['__kernel_start'];at=lambda a,n:raw[a-start:a-start+n]
 require(len(raw)==s['__kernel_end']-start,'Whole snapshot extent differs')
 boot=read_receipt(exe['image']);image=candidate.runtime.elf(boot)
 for segment in image['segments']:
  if segment['type']==1 and segment['flags']==5:
   require(at(segment['physical'],segment['file_bytes'])==boot[segment['offset']:segment['offset']+segment['file_bytes']], 'Immutable actual native/caller memory differs')
 require(at(s['done'],8)==b'HKXCTL01','Completion marker differs')
 cpu=support.cpu_registers(read_receipt(machine['cpu_registers']).decode())
 require(cpu['cpl']==0 and cpu['hlt']==1 and cpu['cr3']==s['pml4'] and not cpu['rfl']&512 and s['controls_halt']<=cpu['rip']<=s['controls_halt']+3,'Actual halt differs')
 rows=[]
 for index,(name,result) in enumerate(CASES):
  sample=at(s['samples']+SAMPLE_BYTES*index,SAMPLE_BYTES);before,after=sample[:ROOT_BYTES],sample[ROOT_BYTES:2*ROOT_BYTES]
  words=struct.unpack_from('<10Q',sample,ROOT_BYTES*2)
  require(words[:2]==(result,index),'Actual native status/order differs')
  require(words[2]==words[6] and words[3]==words[7] and words[4]==words[8]==s['pml4'],'Native changed mode/root')
  require(words[2]&2147549185==2147549185 and words[3]&135328==(160 if index==8 else 32),'Actual mode differs')
  require(bool(words[5]&512)==bool(words[9]&512)==(index==9),'Actual IF differs')
  expected_before(before,s,index);wanted=bytearray(before)
  if index==0:
   old=struct.unpack_from('<Q',before)[0];struct.pack_into('<Q',wanted,0,old&~4)
   struct.pack_into('<8Q',wanted,s['receipt']-s['pml4'],int.from_bytes(b'HKXIT001','little'),1,s['pml4'],old,old&~4,s['process'],s['runtime'],s['pml4'])
  require(after==wanted,'Unexpected root bytes changed: '+name)
  rows.append(dict(name=name,result=result,before_sha256=sha(before),after_sha256=sha(after),full_root_bytes_compared=ROOT_BYTES,refusal_roots_unchanged=index!=0,cpu_words=list(words)))
 points=dict(enter=s[candidate.EXPORT],returned=s['control_return'])
 records,unexecuted,raw_count=traceproof.trace_records((directory/'hardware.log').read_bytes(),points,dict(enter=candidate.EXPORT,returned=''))
 require(len(records)==22,'Native trace count differs')
 for n,record in enumerate(records):
  index=n//2;enter=n%2==0;kind='enter' if enter else 'returned';point=points[kind]
  require(record['boundary']==kind,'Native trace order differs');cpu=record['cpu']
  sampled=rows[index]['cpu_words'];offset=2 if enter else 6
  wanted=dict(rip=point,r12=index,r13=s['samples']+SAMPLE_BYTES*index,rsp=s['stack_top']-(8 if enter else 0),
   cr0=sampled[offset],cr4=sampled[offset+1],cr3=sampled[offset+2])
  if enter:wanted.update(rdi=s['runtime'],rsi=s['process'],rdx=s['pml4']+(4096 if index==2 else 0),rcx=s['receipt'],r8=s['__kernel_start'],r9=s['__kernel_end'])
  else:wanted['rax']=CASES[index][1]
  require(all(cpu[k]==v for k,v in wanted.items()) and
   bool(cpu['rfl']&512)==bool(sampled[offset+3]&512)==(index==9) and
   cpu['efer']==0xd00,
   'Actual arguments/result/mode/stack differs')
 return json.loads(json.dumps(dict(status='PASS',cases=rows,raw_trace_records=raw_count,
  unexecuted_stopped_notifications=unexecuted,actual_native_calls=11,refusals=10,successes=1,traced_entry_return_pairs=11,
  physical_pages_released=0,post_deactivation_cpl3_fault_tests=0,pcide_or_la57_execution_controls=0,
  production_process_executions=0),sort_keys=True,allow_nan=False))

def machine_binding(directory,exe,binding,machine,qemu):
 require(json.loads((directory/'machine.json').read_bytes())==machine and machine['returncode']==0,'Machine receipt differs')
 argv=machine['command'];chars=argv[argv.index('-chardev')+1]
 require(re.fullmatch(r'socket,id=qmp,fd=\d+',chars),'QMP transport differs');fd=int(chars.rsplit('=',1)[1])
 require(argv==argv_for(directory,machine['board'],qemu,exe['image'],binding['symbols'],fd),'Actual QEMU command differs')
 require(json.loads((directory/'launch.json').read_bytes())==dict(command=argv,board=machine['board'],
  image=exe['image'],started_monotonic_ns=machine['started_monotonic_ns'],dumps=[]),'Launch attribution differs')
 require(machine['image']==exe['image'] and machine['cpu_registers']['path']==str(directory/'cpu-registers.txt') and
  machine['pic_registers']['path']==str(directory/'pic-registers.txt'),'Saved register/image identities differ')
 s=binding['symbols'];require(len(machine['dumps'])==1,'Dump inventory differs');dump=machine['dumps'][0]
 require(dump['address']==s['__kernel_start'] and dump['bytes']==s['__kernel_end']-s['__kernel_start'] and
  dump['file']['path']==str(directory/'kernel.bin'),'Actual snapshot interval/path differs')
 journal=qmp.read_journal((directory/'qmp.jsonl').read_bytes(),machine['started_monotonic_ns'],machine['finished_monotonic_ns'])
 return qmp.bind_observations(journal,[dict(stopped_monotonic_ns=machine['stopped_monotonic_ns'],cpu_text=read_receipt(machine['cpu_registers']).decode(),
  pic_text=read_receipt(machine['pic_registers']).decode(),dumps=machine['dumps'])],allowed_physical_reads={'xp /1gx 0x%x'%binding['symbols']['done']})

def verify(report,*,verify_image=True):
 if isinstance(report,(str,Path)):report=json.loads(Path(report).read_bytes())
 require(report['schema']==SCHEMA and report['status']=='PASS','Expected control PASS')
 built=(candidate.verify(report['runtime_report']['path']) if verify_image else json.loads(read_receipt(report['runtime_report'])))
 require(built['status']=='BUILT' and built['native_linked_object_count']==104,'Control image dependency differs')
 configure(built);candidate.component(built['component'],built['commands'])
 require(report['binding']==image_binding(report['executable'],built['component']['native_object']),'Image binding differs')
 require(report['sources']==source_inputs(built) and set(report['input_snapshots'])==set(report['sources']),
  'Control source/snapshot inventory differs')
 for name,row in report['sources'].items():
  require(read_receipt(row)==read_receipt(report['input_snapshots'][name]),'Control source snapshot differs')
 expected_tools={n:built['tools'][n] for n in ('cc','ld','objcopy')};expected_tools['python']=identity(sys.executable)
 require(set(report['tools'])==set(expected_tools)|{'qemu','qemu_binary'} and
  all(report['tools'][n]==r for n,r in expected_tools.items()) and
  report['tools']['qemu']['sha256']=='ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6' and
  report['tools']['qemu_binary']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067','Control tool inventory differs')
 for row in report['tools'].values():read_receipt(row)
 require(report['actual_native_calls']==22 and report['refusals']==20 and report['boots']==2 and
  report['production_process_executions']==report['physical_pages_released']==report['claims_released']==
  report['post_deactivation_cpl3_fault_tests']==report['pcide_or_la57_execution_controls']==
  report['new_compiler_executions']==report['new_native_host_executions']==0 and
  report['runtime_qualified'] is report['default_profile_changed'] is report['smp_or_nested_entry_qualified'] is False and
  report['single_bsp_exclusive_ownership_required'] is True and report['full_linux_acceptance']=='HOLD','Control scope differs')
 output=Path(report['output']);tools=report['tools'];exe=report['executable'];rows=report['commands']
 expected=[('assemble-controls',[tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',str(SOURCE),'-o',str(output/'controls.o')]),
  ('link-controls',[tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',str(LINKER),'-o',
    str(output/'controls.elf'),str(output/'controls.o'),built['component']['native_object']['path']]),
  ('convert-controls',[tools['objcopy']['path'],'-O','elf32-i386',str(output/'controls.elf'),str(output/'controls32.elf')])]
 require(len(rows)==3 and json.loads((output/'commands.json').read_bytes())==rows,'Control command journal differs')
 require(exe['observer']['path']==str(output/'controls.o') and exe['linked']['path']==str(output/'controls.elf') and
  exe['image']['path']==str(output/'controls32.elf') and exe['linker']==identity(LINKER),'Control output paths differ')
 keys={'label','command','cwd','returncode','timeout_seconds','elapsed_seconds','temporary_directory',
  'isolated_compiler_environment','input_sha256','inherited_descriptors','stdout','stderr'}
 for row,(label,argv) in zip(rows,expected,strict=True):
  require(set(row)==keys and row['label']==label and row['command']==argv and row['cwd']==str(output) and
   row['temporary_directory']==str(output) and row['returncode']==0 and row['timeout_seconds']==900 and
   row['input_sha256'] is None and row['isolated_compiler_environment'] is False and row['inherited_descriptors']==[],
   'Control command attribution differs')
  require(type(row['elapsed_seconds']) in (int,float) and math.isfinite(row['elapsed_seconds']) and row['elapsed_seconds']>=0,
   'Invalid control command duration')
  for stream in ('stdout','stderr'):
   require(row[stream]['path']==str(output/(label+'.'+stream)),'Control log path differs');read_receipt(row[stream])
 require([r['board'] for r in report['results']]==['pc','q35'],'Board inventory differs')
 for row in report['results']:
  directory=Path(report['output'])/row['board'];exe=report['executable'];binding=report['binding']
  require(machine_binding(directory,exe,binding,row['machine'],report['tools']['qemu'])==row['machine_binding'],'Saved QMP differs')
  require(observe(directory,exe,binding,row['machine'])==row['observations'],'Saved native controls differ')
 require(report['artifact_files']==artifacts(output),'Complete control artifact inventory differs')
 return dict(status='PASS',saved_guests=2,observed_native_calls=22,refusals=20,new_guest_executions=0)

def main():
 parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
 for name in ('runtime-report','qemu','qemu-binary','output','verify-report'):parser.add_argument('--'+name,type=Path)
 args=parser.parse_args()
 if args.verify_report:
  require(not any((args.runtime_report,args.qemu,args.qemu_binary,args.output)),'Readback arguments conflict')
  print(json.dumps(verify(args.verify_report),sort_keys=True));return
 require(all((args.runtime_report,args.qemu,args.qemu_binary,args.output)),'Missing argument')
 built=candidate.verify(args.runtime_report);configure(built);output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);journal=[]
 report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_report=identity(args.runtime_report),results=[],
  production_process_executions=0,physical_pages_released=0,claims_released=0,post_deactivation_cpl3_fault_tests=0,
  pcide_or_la57_execution_controls=0,new_compiler_executions=0,new_native_host_executions=0,runtime_qualified=False,
  default_profile_changed=False,smp_or_nested_entry_qualified=False,single_bsp_exclusive_ownership_required=True,
  full_linux_acceptance='HOLD',commands=journal)
 try:
  sources=source_inputs(built)
  tools={n:built['tools'][n] for n in ('cc','ld','objcopy')}
  tools.update(python=identity(sys.executable),qemu=identity(args.qemu),qemu_binary=identity(args.qemu_binary))
  require(tools['qemu']['sha256']=='ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6' and tools['qemu_binary']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067','Qualified QEMU differs')
  exe,binding=build_image(output,built,journal)
  report.update(sources=sources,input_snapshots=candidate.common.save_inputs(output,sources),tools=tools,executable=exe,binding=binding)
  for board in ('pc','q35'):
   directory=output/board;directory.mkdir();machine=run_guest(directory,board,tools['qemu'],exe,binding)
   row=dict(board=board,machine=machine,machine_binding=machine_binding(directory,exe,binding,machine,tools['qemu']),observations=observe(directory,exe,binding,machine))
   report['results'].append(row);write_json(output/'report.json',report);print(board+' native controls PASS',flush=True)
  report.update(status='PASS',boots=2,actual_native_calls=22,refusals=20,artifact_files=artifacts(output))
  report['saved_replay']=verify(report,verify_image=False)
 except BaseException as error:report.update(status='FAIL',error=repr(error));raise
 finally:write_json(output/'report.json',report)
 print(json.dumps({k:report[k] for k in ('status','boots','actual_native_calls','refusals')},sort_keys=True))

if __name__=='__main__':main()
