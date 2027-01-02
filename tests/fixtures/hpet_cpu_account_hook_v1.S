/* SPDX-License-Identifier: GPL-2.0-only */
/* One fixed BSP/initial-task owner. All measured execution is CPL0 kernel time. */
.set HPET, 0xfed00000
.set OWNER, 0x485045540001
.set CLOCK_ID, 0x8000000000000009
.set TASK_ID, 0x8000000000000005
.set RECORD_BYTES, 5440
.section .multiboot,"a"
.align 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .boot,"ax"
.code32
.global _start,protected32,long64,halt_forever,fixture_code_end
_start:
  cli
  cld
  lgdt gdt_ptr
  ljmp $8,$protected32
protected32:
  mov $16,%ax
  mov %ax,%ds
  mov %ax,%es
  mov %ax,%ss
  mov $boot_top,%esp
  xor %eax,%eax
  mov $pml4,%edi
  mov $5120,%ecx
  rep stosl
  mov $pdpt+3,%eax
  mov %eax,pml4
  mov $pd0+3,%eax
  mov %eax,pdpt
  mov $pd3+3,%eax
  mov %eax,pdpt+24
  mov $pd0,%edi
  mov $0x83,%eax
  mov $512,%ecx
1:
  mov %eax,(%edi)
  add $0x200000,%eax
  add $8,%edi
  loop 1b
  mov $pt_hpet+3,%eax
  mov %eax,pd3+4016
  movl $0xfed0001b,pt_hpet+2048
  movl $0x80000000,pt_hpet+2052
  mov %cr4,%eax
  and $0xfffdefdf,%eax
  or $0x20,%eax
  mov %eax,%cr4
  mov $pml4,%eax
  mov %eax,%cr3
  mov $0xc0000080,%ecx
  rdmsr
  or $0x900,%eax
  wrmsr
  mov %cr0,%eax
  or $0x80010001,%eax
  mov %eax,%cr0
  ljmp $24,$long64
.code64
long64:
  mov $16,%eax
  mov %ax,%ds
  mov %ax,%es
  mov %ax,%ss
  xor %eax,%eax
  mov %ax,%fs
  mov %ax,%gs
  mov $boot_top,%rsp
  movabs $0xa5a5a5a5a5a5a5a5,%rax
  mov $hpet_state,%edi
  mov $3072,%ecx
  rep stosq
  mov $history,%edi
  mov $8192,%ecx
  rep stosq
  mov $boot_stack,%edi
  mov $64,%ecx
  rep stosq
  xor %eax,%eax
  mov $hpet_state,%edi
  mov $64,%ecx
  rep stosq
  mov $hook_state,%edi
  mov $258,%ecx
  rep stosq
  mov $configuration,%edi
  mov $512,%ecx
  rep stosq
  mov $observer,%edi
  mov $512,%ecx
  rep stosq
  movabs $0x3141535043545048,%rax
  mov %rax,observer
  movq $1,observer+8
  movq $1,observer+16
  movq $MODE,observer+24
  movabs $COUNTER_SEED,%rax
  mov %rax,observer+32
  movq $0,observer+40
  mov $HPET,%ebx
  mov (%rbx),%rax
  mov %rax,observer+64
  mov 16(%rbx),%rax
  mov %rax,observer+72
  test $3,%eax
  jnz failed
  mov 32(%rbx),%rax
  mov %rax,observer+80
  mov $observer+512,%edi
  call observe_timers
  movabs $COUNTER_SEED,%rax
  mov %eax,240(%rbx)
  shr $32,%rax
  mov %eax,244(%rbx)
  mfence
  call observe_counter
  mov %rax,observer+88
  mov $hpet_state,%edi
  mov $512,%esi
  movabs $OWNER,%rdx
  mov $HPET,%ecx
  call f0
  mov %rax,observer+256
  addq $1,observer+40
  test %rax,%rax
  jnz failed
  call observe_counter
  mov %rax,observer+96
  mov $hpet_state,%edi
  mov $512,%esi
  movabs $OWNER,%rdx
  mov $sample_page+64,%ecx
  mov $64,%r8d
  call f1
  mov %rax,observer+264
  addq $1,observer+40
  test %rax,%rax
  jnz failed
  call observe_counter
  mov %rax,observer+104
  movq $1,configuration
  movabs $CLOCK_ID,%rax
  mov %rax,configuration+8
  mov $configuration,%edi
  mov $16,%esi
  mov $sample_page+64,%edx
  mov $64,%ecx
  mov $hook_state,%r8d
  mov $64,%r9d
  call native_hpet_clock_domain_init_v1
  mov %rax,observer+272
  addq $1,observer+40
  test %rax,%rax
  jnz failed
  mov $hook_state,%edi
  mov $64,%esi
  mov $sample_page+64,%edx
  mov $64,%ecx
  mov $configuration+256,%r8d
  mov $128,%r9d
  call native_hpet_clock_domain_sample_v1
  mov %rax,observer+280
  addq $1,observer+40
  test %rax,%rax
  jnz failed
  movq $1,configuration+64
  movq $37,configuration+72
  movq $37,configuration+80
  movabs $TASK_ID,%rax
  mov %rax,configuration+88
  movabs $CLOCK_ID,%rax
  mov %rax,configuration+96
  mov configuration+336,%rax
  mov %rax,configuration+104
  mov $configuration+64,%edi
  mov $64,%esi
  mov $hook_state+64,%edx
  mov $128,%ecx
  call native_task_cpu_intervals_init_v1
  mov %rax,observer+288
  addq $1,observer+40
  test %rax,%rax
  jnz failed
  movq $1,configuration+128
  movq $37,configuration+136
  movabs $TASK_ID,%rax
  mov %rax,configuration+144
  movq $12,configuration+152
  mov $configuration+128,%edi
  mov $32,%esi
  mov $hook_state+192,%edx
  mov $328,%ecx
  call native_task_accounting_init
  mov %rax,observer+296
  addq $1,observer+40
  test %rax,%rax
  jnz failed
  mov $hpet_state,%esi
  mov $initial,%edi
  mov $64,%ecx
  rep movsq
  mov $hook_state,%esi
  mov $258,%ecx
  rep movsq
  mov $sample_page+64,%esi
  mov $8,%ecx
  rep movsq
  mov $configuration+256,%esi
  mov $16,%ecx
  rep movsq
  movq $1,configuration+192
  movq $0,observer+48
  movq $2,observer+16
step_loop:
  mov observer+48,%rax
  imul $RECORD_BYTES,%rax,%rax
  add $history,%rax
  mov %rax,observer+56
  mov %rax,%rdi
  mov observer+48,%rax
  mov %rax,(%rdi)
  xor %eax,%eax
  cmpq $7,observer+48
  jne kernel_phase
  mov $5,%eax
kernel_phase:
  mov %rax,8(%rdi)
  mov %rax,configuration+200
  xor %eax,%eax
  cmpq $8,observer+48
  jne expected_control
  mov $9,%eax
expected_control:
.if MODE == 1
  movabs $0x100000000,%rax
.endif
  mov %rax,16(%rdi)
  mov observer+40,%rax
  mov %rax,56(%rdi)
  mov %rsp,72(%rdi)
  add $128,%rdi
  mov $hpet_state,%esi
  mov $64,%ecx
  rep movsq
  mov $sample_page+64,%esi
  mov $8,%ecx
  rep movsq
  mov $hook_state,%esi
  mov $258,%ecx
  rep movsq
  call observe_counter
  mov observer+56,%rdi
  mov %rax,40(%rdi)
.if MODE == 2
  mov $HPET,%ebx
  andl $0xfffffffe,16(%rbx)
  mfence
.endif
  mov $hpet_state,%edi
  mov $512,%esi
  movabs $OWNER,%rdx
  mov $sample_page+64,%ecx
  mov $64,%r8d
  call f1
  addq $1,observer+40
  mov observer+56,%rdi
  mov %rax,24(%rdi)
.if MODE == 2
  cmp $8,%rax
  jne failed
  movq $-1,32(%rdi)
  jmp observed_step
.else
  test %rax,%rax
  jnz failed
.endif
  call observe_counter
  mov observer+56,%rdi
  mov %rax,48(%rdi)
  mov $sample_page+64,%edi
  mov $64,%esi
  mov $configuration+192,%edx
  mov $16,%ecx
  mov $hook_state,%r8d
  mov $2064,%r9d
  call native_task_hpet_cpu_account_hook_v1
  addq $1,observer+40
  mov observer+56,%rdi
  mov %rax,32(%rdi)
  cmp 16(%rdi),%rax
  jne failed
observed_step:
  mov observer+56,%rdi
  mov observer+40,%rax
  mov %rax,64(%rdi)
  add $2768,%rdi
  mov $hpet_state,%esi
  mov $64,%ecx
  rep movsq
  mov $sample_page+64,%esi
  mov $8,%ecx
  rep movsq
  mov $hook_state,%esi
  mov $258,%ecx
  rep movsq
  addq $1,observer+48
.if MODE == 0
  cmpq $9,observer+48
  jb step_loop
.endif
  mov $observer+768,%edi
  call observe_timers
  mov $HPET,%ebx
  mov (%rbx),%rax
  mov %rax,observer+112
  mov 16(%rbx),%rax
  mov %rax,observer+120
  mov 32(%rbx),%rax
  mov %rax,observer+128
  pushfq
  pop %rax
  mov %rax,observer+136
  mov %cr3,%rax
  mov %rax,observer+144
  mov %cr0,%rax
  mov %rax,observer+152
  mov %cr4,%rax
  mov %rax,observer+160
  mov $0xc0000080,%ecx
  rdmsr
  shl $32,%rdx
  or %rdx,%rax
  mov %rax,observer+168
  mov $0x277,%ecx
  rdmsr
  shl $32,%rdx
  or %rdx,%rax
  mov %rax,observer+176
  mov %rsp,observer+184
  movq $4,observer+16
  jmp halt_forever
failed:
  mov %rax,observer+248
  movq $255,observer+16
halt_forever:
  cli
  hlt
  jmp halt_forever
observe_counter:
  mov $HPET,%r9d
  mov $32,%edx
counter_retry:
  mov 244(%r9),%ecx
  mov 240(%r9),%eax
  mov 244(%r9),%r8d
  cmp %r8d,%ecx
  je counter_stable
  dec %edx
  jnz counter_retry
  jmp failed
counter_stable:
  shl $32,%rcx
  or %rcx,%rax
  ret
observe_timers:
  mov observer+64,%rcx
  shr $8,%rcx
  and $31,%ecx
  inc %ecx
  mov $HPET+256,%r9d
timer_loop:
  mov (%r9),%rax
  mov %rax,(%rdi)
  add $32,%r9
  add $8,%rdi
  dec %ecx
  jnz timer_loop
  ret
fixture_code_end:
.align 16
gdt:
.quad 0,0x00cf9b000000ffff,0x00cf93000000ffff,0x00af9b000000ffff
gdt_end:
gdt_ptr:
.word gdt_end-gdt-1
.long gdt
.section .paging,"aw",@nobits
.align 4096
.global pml4,pdpt,pd0,pd3,pt_hpet
pml4: .zero 4096
pdpt: .zero 4096
pd0: .zero 4096
pd3: .zero 4096
pt_hpet: .zero 4096
.section .hpet_state,"aw",@nobits
.global hpet_state
hpet_state: .zero 4096
.section .sample,"aw",@nobits
.global sample_page
sample_page: .zero 4096
.section .hook_state,"aw",@nobits
.global hook_state
hook_state: .zero 4096
.section .configuration,"aw",@nobits
.global configuration
configuration: .zero 4096
.section .observer,"aw",@nobits
.global observer
observer: .zero 4096
.section .initial,"aw",@nobits
.global initial
initial: .zero 4096
.section .history,"aw",@nobits
.global history
history: .zero 65536
.section .stack,"aw",@nobits
.global boot_stack,boot_top
boot_stack: .zero 65536
boot_top:
.section .note.GNU-stack,"",@progbits
