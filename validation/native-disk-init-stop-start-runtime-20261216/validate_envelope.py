#!/usr/bin/env python3
"""Assemble and bind the actual 51-byte fatal envelope; execute no native code."""
import copy, hashlib, json, struct, subprocess, sys
from pathlib import Path

ROOT=Path('/tmp/heptakernel-284970/stop-integration')
OUT=Path('/workspace/scratch/284970d60e09/stop94-tests/envelope-unit')
OUT.mkdir(parents=True,exist_ok=False)
sys.path.insert(0,str(ROOT/'tools'))
import check_disk_init_boot_stack as proof
SOURCE=""".code64
.text
.global fatal_status,stop_report_arguments_site,stop_start_arguments_site
.global stop_report_call_site,stop_report_call_return,stop_report_restore_return,halt_forever
.global native_disk_init_stop_start,native_disk_init_stop_report
.global runtime_state,exec_fetch_context,exec_fetch_context_end,stop_report_state
fatal_status:
 cli
stop_report_arguments_site:
 pushq %r12
 movq %rsp,%r12
 andq $-16,%rsp
stop_start_arguments_site:
 movq %rax,%r8
 leaq exec_fetch_context(%rip),%rdi
 movl $512,%esi
 leaq stop_report_state(%rip),%rdx
 movl $16,%ecx
stop_report_call_site:
 call native_disk_init_stop_start
stop_report_call_return:
 movq %r12,%rsp
 popq %r12
stop_report_restore_return:
halt_forever:
 cli
 hlt
 jmp halt_forever
native_disk_init_stop_start:
 nop
 ret
native_disk_init_stop_report:
 nop
 ret
.bss
.balign 16
runtime_state:
exec_fetch_context:
 .skip 512
exec_fetch_context_end:
stop_report_state:
 .skip 16
.section .note.GNU-stack,"",@progbits
"""
source=OUT/'fixture.S';source.write_text(SOURCE)
commands=[
 ['as','--64','-o',str(OUT/'fixture.o'),str(source)],
 ['ld','-nostdlib','-z','noexecstack','-Ttext=0x100000','--entry=fatal_status','-o',str(OUT/'fixture64.elf'),str(OUT/'fixture.o')],
 ['objcopy','-O','elf32-i386',str(OUT/'fixture64.elf'),str(OUT/'fixture32.elf')],
]
for argv in commands:
 r=subprocess.run(argv,capture_output=True,timeout=30)
 assert r.returncode==0 and not r.stdout and not r.stderr,(argv,r.returncode,r.stdout,r.stderr)
paths=[OUT/'fixture64.elf',OUT/'fixture32.elf']
original=[p.read_bytes() for p in paths]
images=[proof.elf(raw) for raw in original]
symbols={name:row['value'] for name,row in images[0]['symbols'].items()}
baseline=proof.bind_stop_envelope(images,symbols,proof.STOP_KINDS[1])
assert baseline['bytes']==51 and baseline['root_bytes']==[512,16]
assert baseline['machine_argument_words']==5 and baseline['full_rax_transported_to_r8']
assert baseline['parts']['status_scalar']['hex']=='4989c0'
parts=baseline['parts']
mutations=[
 ('status-narrowed','status_scalar',0,b'\x49',b'\x41'),
 ('status-source','status_scalar',2,b'\xc0',b'\xc8'),
 ('runtime-length','runtime_bytes',1,struct.pack('<I',512),struct.pack('<I',511)),
 ('observation-length','observation_bytes',1,struct.pack('<I',16),struct.pack('<I',15)),
 ('save-r12','save_r12',1,b'\x54',b'\x55'),
 ('save-rsp','save_rsp',2,b'\xe4',b'\xe5'),
 ('alignment','align_rsp',3,b'\xf0',b'\xf8'),
 ('restore-rsp','restore_rsp',2,b'\xe4',b'\xec'),
 ('restore-r12','restore_r12',1,b'\x5c',b'\x5d'),
]
for name in ('runtime_root','observation_root'):
 raw=bytes.fromhex(parts[name]['hex'])
 mutations.append((name,name,3,raw[3:],struct.pack('<i',struct.unpack('<i',raw[3:])[0]+8)))
raw=bytes.fromhex(parts['native_call']['hex'])
mutations.append(('target','native_call',1,raw[1:],struct.pack('<i',
 symbols['native_disk_init_stop_report']-(parts['native_call']['address']+5))))
controls=[]
for name,part,offset,before,after in mutations:
 changed=[]
 for index,(raw,image) in enumerate(zip(original,images,strict=True)):
  data=bytearray(raw);section=image['sections']['.text']
  at=section['offset']+parts[part]['address']-section['address']+offset
  assert data[at:at+len(before)]==before
  data[at:at+len(before)]=after
  path=OUT/f'{name}-{image["bits"]}.elf';path.write_bytes(data)
  changed.append(proof.elf(path.read_bytes()))
 try:proof.bind_stop_envelope(changed,symbols,proof.STOP_KINDS[1])
 except proof.ProofError as e:
  assert 'stop envelope byte binding failed' in str(e)
  controls.append(dict(name=name,status='REJECT',reason=str(e)))
 else:raise AssertionError(('accepted mutation',name))
try:proof.bind_stop_envelope(images,symbols,proof.STOP_KINDS[0])
except proof.ProofError as e:controls.append(dict(name='wrong-kind',status='REJECT',reason=str(e)))
else:raise AssertionError('accepted wrong kind')
assert len(controls)==13 and [p.read_bytes() for p in paths]==original
report=dict(schema='heptakernel.stop-envelope-assembled-unit.v1',status='PASS',
 commands=commands,checker=proof.identity(ROOT/'tools/check_disk_init_boot_stack.py'),
 source=proof.identity(source),images=[proof.identity(p) for p in paths],baseline=baseline,
 rejected_controls=len(controls),controls=controls,
 native_function_executions=0,guest_executions=0,
 privilege_executions=0,changed_images_executed=0,production_runtime_qualified=False)
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:report[k] for k in ('status','rejected_controls','native_function_executions','guest_executions','production_runtime_qualified')},sort_keys=True))
