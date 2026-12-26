#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build guarded HIA source quiescence and continuation-route detachment."""
from __future__ import annotations
import argparse,json,shutil,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import build_x86_owner_terminal_release_v2 as prior
require,identity,read,sha=prior.require,prior.identity,prior.read,prior.sha
SCHEMA='heptakernel.owner-terminal-teardown-native.v3'
SOURCE=ROOT/'src/x86_owner_terminal_teardown_v3.hepta'
SOURCE_SHA256='1da7b6c3aba5fc86f891270b4d8ab273772632d30b17ebcf2834bdfe9f482105'
EXPORTS=prior.EXPORTS+['f31','f32']
OLD_CORE=96418
CORE_END=110571
BODIES={
 'f31':(96418,97284,'a2769ac65a729ee76d08802a7340d36b2c784e07bb3d7cb0272db2fe1d27ca9c'),
 'f32':(97284,102902,'5e4603c02d7771d4e34fb5700e30667673e15964cef0f3fc1cbda158852789b7'),
 'f33':(102902,106491,'495e973e53d2f02687cae6b9c003795fe9a49edf5672317beb09b0dadc74042e'),
 'f34':(106491,106795,'e9da460a76ac8b38788ef3ac36c266c870846144490dafd1879b5cf107a88396'),
 'f35':(106795,110571,'994cfdcfd5704e96cfa325532aaf3b5cb4f51d81cec5cc5a4b65d02df73906f2')}
OFFSETS=dict(f7=0x35e1,f20=0xf739,f21=64954,f28=93472,f29=94059,f30=96051,
             **{name:row[0] for name,row in BODIES.items()})
CALLS={
 'f31':[(0x179b1,'f33'),(0x17b30,'f33')],
 'f32':[(0x17c6e,'f29'),(0x182a2,'f20'),(0x182f0,'f7'),(0x18367,'f7'),
        (0x183de,'f7'),(0x1842c,'f7'),(0x1847a,'f7'),(0x1875d,'f34'),
        (0x1878c,'f34'),(0x187bb,'f34'),(0x18833,'f35'),(0x1897d,'f29'),
        (0x189cb,'f7'),(0x18a19,'f7'),(0x18d74,'f35'),(0x18efc,'f35'),
        (0x18f4a,'f7'),(0x18f98,'f7'),(0x18fe6,'f7'),(0x19007,'f29')],
 'f33':[(0x19d16,'f28')],'f34':[],'f35':[(0x1a906,'f7'),(0x1ad8e,'f7')]}
WRAPPERS={
 'f31':'554889e54881ec500000004889f8488985b0ffffff488dbdb0ffffff488db5c0ffffffe81fc4ffff488b85c0ffffffc9c3',
 'f32':'554889e54881ec900000004889f848898570ffffff4889f048898580ffffff4889d048898590ffffff4889c8488985a0ffffff4c89c0488985b0ffffff488dbd70ffffff488db5c0ffffffe828c7ffff488b85c0ffffffc9c3'}

def source():
 old,_=prior.canonical_source();raw=SOURCE.read_bytes()
 require(sha(raw)==SOURCE_SHA256,'Teardown source changed')
 before,after=prior.functions(old),prior.functions(raw)
 require(list(after)==['f'+str(n) for n in range(36)] and
         all(after[name]==body for name,body in before.items()),'Complete v2 function body changed')
 require(raw.startswith((prior.HEADER+'exports('+','.join(EXPORTS)+')\n').encode()),'Teardown exports changed')
 return raw,dict(schema='heptakernel.owner-terminal-teardown-source.v3',
  source=dict(bytes=len(raw),sha256=sha(raw)),original_v2=dict(bytes=len(old),sha256=sha(old)),
  functions=36,exports=EXPORTS,unchanged_original_functions=31,
  appended_functions={name:dict(bytes=len(after[name]),sha256=sha(after[name])) for name in BODIES},
  f31_contract='guard active vector81; mask PIC/LVT and stop timer; no EOI',
  f32_contract='quiet admission, complete gate preflight, dispatch/gate CAS, complete readback',
  statuses=dict(success=0,unchanged_state_refusal=1,partial_or_postcheck_failure=2),
  caller_premises=['fixed BSP and frozen loaded image','control-stack pivot before f32',
   'loaded IDTR base CR3+0x4000 and limit4095','code arguments are exact loaded text symbols'],
  initial_six_frame_release_qualified=False,physical_reclamation_qualified=False)

def sources():
 result=prior.sources()
 for path in (Path(__file__),SOURCE):result[str(path.resolve())]=identity(path)
 return result

def build(compiler_dir,release_report,output):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status='FAIL',output=str(output),actual_compiler_executions=0,
  guest_executions=0,native_target_executions=0,privileged_host_calls=0,runtime_qualified=False,
  default_profile_changed=False,full_linux_acceptance='HOLD',initial_six_frame_release_qualified=False,
  physical_reclamation_qualified=False,stack_pivot_in_hia=False,loaded_idtr_observed_in_hia=False)
 try:
  report.update(release_report=identity(release_report),source_inputs=sources())
  previous,aliases=parent(report['release_report']);raw,proof=source()
  report.update(owner_report=previous['owner_report'],quiet_report=previous['quiet_report'],
   qualification=prior.owner.qualification(compiler_dir),source_functions=36,source_exports=EXPORTS,
   composition=proof,symbol_renames=aliases)
  (output/'compiler.hepta').write_bytes(raw);report['compiler_input']=identity(output/'compiler.hepta')
  records=[];report['compilations']=records
  for number in (1,2):
   command=[report['qualification']['compiler']['path']]
   result=subprocess.run(command,input=raw,capture_output=True,env={'PATH':''},cwd=output,timeout=60)
   obj,err=output/f'raw-{number}.o',output/f'compile-{number}.stderr';obj.write_bytes(result.stdout);err.write_bytes(result.stderr)
   records.append(dict(command=command,environment={'PATH':''},cwd=str(output),returncode=result.returncode,
                       object=identity(obj),stderr=identity(err)))
   report['actual_compiler_executions']+=1
   require(result.returncode==0 and not result.stderr,'Locked compiler refused teardown source')
  require(read(records[0]['object'])==read(records[1]['object']),'Native compilation is not reproducible')
  tool=shutil.which('objcopy');require(tool is not None,'objcopy required');report['objcopy']=identity(tool)
  obj=output/'owner-terminal-teardown.o';command=prior.alias_command(report['objcopy']['path'],aliases,records[0]['object']['path'],str(obj))
  result=subprocess.run(command,capture_output=True,cwd=output,timeout=60)
  stdout,stderr=output/'alias.stdout',output/'alias.stderr';stdout.write_bytes(result.stdout);stderr.write_bytes(result.stderr)
  report['alias_command']=dict(command=command,cwd=str(output),returncode=result.returncode,stdout=identity(stdout),stderr=identity(stderr))
  require(result.returncode==0 and not result.stdout and not result.stderr,'Native alias failed')
  report['object']=identity(obj);report['object_binding']=binding(read(records[0]['object']),read(report['object']),
    read(previous['compilations'][0]['object']),aliases)
  report['status']='COMPILED';verify(report)
 except BaseException as error:
  report.update(status='FAIL',error=repr(error));raise
 finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
 return report

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ('compiler-dir','release-report','output','verify'):parser.add_argument('--'+name,type=Path)
 args=parser.parse_args()
 if args.verify:
  require(not(args.compiler_dir or args.release_report or args.output),'Conflicting build and verify options');result=verify(args.verify)
 else:
  require(args.compiler_dir and args.release_report and args.output,'Explicit build inputs required')
  result=build(args.compiler_dir,args.release_report,args.output)
 print(json.dumps(dict(status=result['status'],object=result['object'],object_binding=result['object_binding']),sort_keys=True))

def parent(row):
 value=prior.verify(json.loads(read(row)))
 require(read(value['compiler_input'])==prior.SOURCE.read_bytes(),'Parent compiler input changed')
 aliases=dict(value['symbol_renames'])
 aliases.update(f31='hia_owner_terminal_quiesce_v3',f32='hia_owner_terminal_detach_v3',
                f33='hia_owner_terminal_hardware_guard_v3',f34='hia_owner_terminal_gate_v3',
                f35='hia_owner_terminal_idt_v3')
 require(len(set(aliases.values()))==36,'Teardown aliases collide')
 return value,aliases

def binding(raw,aliased,old_raw,aliases):
 result=prior.owner.object_binding(raw,aliased,EXPORTS,aliases)
 result.update(declared_alias_count=36,internal_function_count_from_source=36)
 before,after=prior.owner.elf_object(old_raw),prior.owner.elf_object(raw)
 old,text=before['sections']['.text']['data'],after['sections']['.text']['data']
 a,b=before['symbols'],after['symbols']
 require(set(a)==set(prior.EXPORTS) and set(b)==set(EXPORTS),'Teardown export inventory differs')
 require(min(row['value'] for row in a.values())==OLD_CORE and
         min(row['value'] for row in b.values())==CORE_END,'Internal body boundary differs')
 require(text[:OLD_CORE]==old[:OLD_CORE],'Complete v2 native core changed')
 bodies,calls={},{}
 for name,(start,end,digest) in BODIES.items():
  body=text[start:end]
  require(sha(body)==digest and body[:7]==bytes.fromhex('554889e54881ec'),'Teardown native body changed: '+name)
  frame=struct.unpack_from('<I',body,7)[0]
  bodies[name]=dict(offset=start,bytes=end-start,sha256=digest,frame_bytes=frame,
                    argument_rbp_offset=-frame,result_rbp_offset=512-frame)
  calls[name]=[]
  for at,target in CALLS[name]:
   require(start<=at<end-4 and text[at]==0xe8 and
           at+5+struct.unpack_from('<i',text,at+1)[0]==OFFSETS[target],'Teardown internal call differs')
   calls[name].append(dict(call_offset=at,return_offset=at+5,target_function=target,
                          target_offset=OFFSETS[target],instruction_hex=text[at:at+5].hex()))
 preserved={};delta=CORE_END-OLD_CORE
 for name in prior.EXPORTS:
  require(b[name]==dict(a[name],value=a[name]['value']+delta),'V2 public wrapper ABI changed')
  old_bytes,where,target=prior.wrapper_call(old,a[name]);new_bytes,new_where,new_target=prior.wrapper_call(text,b[name])
  expected=bytearray(old_bytes);struct.pack_into('<i',expected,where+1,target-(b[name]['value']+where+5))
  require(new_bytes==expected and where==new_where and target==new_target,'V2 wrapper changed beyond displacement')
  preserved[name]=dict(old_offset=a[name]['value'],new_offset=b[name]['value'],bytes=b[name]['size'],internal_body_offset=target)
 end=len(old)+delta
 for name in ('f31','f32'):
  wrapper,_,target=prior.wrapper_call(text,b[name])
  require(wrapper==bytes.fromhex(WRAPPERS[name]) and target==OFFSETS[name] and b[name]['value']==end,
          'New native wrapper or body target changed')
  end+=b[name]['size']
 require(end==len(text),'Unexpected native text suffix')
 result.update(original_v2_core=dict(bytes=OLD_CORE,sha256=sha(old[:OLD_CORE]),preserved=True),
  new_internal_core=dict(offset=OLD_CORE,bytes=CORE_END-OLD_CORE,sha256=sha(text[OLD_CORE:CORE_END])),
  old_wrapper_offset_delta=delta,old_wrappers=preserved,internal_body_offsets=OFFSETS,
  native_bodies=bodies,internal_calls=calls,complete_idt_gate_count=256,
  only_new_changing_destinations=['PIC masks','APIC timer LVT and initial count','fixed IRQ dispatch slot','256 fixed IDT low qwords'],
  stack_pivot_in_hia=False,loaded_idtr_observed_in_hia=False,physical_reclamation_qualified=False)
 return result

def verify(report):
 if isinstance(report,(str,Path)):report=json.loads(Path(report).read_bytes())
 require(report['schema']==SCHEMA and report['status']=='COMPILED','Expected compiled teardown object')
 require(report['source_functions']==36 and report['source_exports']==EXPORTS and
         report['actual_compiler_executions']==2,'Teardown inventory differs')
 require(all(report[k]==0 for k in ('guest_executions','native_target_executions','privileged_host_calls')) and
  all(report[k] is False for k in ('runtime_qualified','default_profile_changed','initial_six_frame_release_qualified',
   'physical_reclamation_qualified','stack_pivot_in_hia','loaded_idtr_observed_in_hia')) and
   report['full_linux_acceptance']=='HOLD','Unsupported teardown scope')
 require(report['source_inputs']==sources(),'Teardown source inventory changed')
 previous,aliases=parent(report['release_report']);raw,proof=source()
 require(report['owner_report']==previous['owner_report'] and report['quiet_report']==previous['quiet_report'] and
   report['composition']==proof and report['symbol_renames']==aliases,'Teardown ancestry or composition changed')
 require(report['qualification']==prior.owner.qualification(report['qualification']['directory']),
         'Locked compiler qualification changed')
 require(read(report['compiler_input'])==raw,'Saved teardown compiler source changed')
 records=report['compilations'];require(len(records)==2,'Expected two actual compilations')
 for row in records:
  require(row['command']==[report['qualification']['compiler']['path']] and row['environment']=={'PATH':''} and
   row['cwd']==report['output'] and row['returncode']==0 and not read(row['stderr']),'Compiler observation changed')
 raw=[read(row['object']) for row in records];require(raw[0]==raw[1],'Repeated native object differs')
 read(report['objcopy']);row=report['alias_command']
 require(row['command']==prior.alias_command(report['objcopy']['path'],aliases,records[0]['object']['path'],report['object']['path']) and
  row['cwd']==report['output'] and row['returncode']==0 and not read(row['stdout']) and not read(row['stderr']),'Alias observation changed')
 require(report['object_binding']==binding(raw[0],read(report['object']),read(previous['compilations'][0]['object']),aliases),
         'Teardown native preservation binding changed')
 return report

if __name__=='__main__':main()
