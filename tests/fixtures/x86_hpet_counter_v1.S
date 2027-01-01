/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent single-BSP HPET qualification transport, not production boot. */
.set HPET, 0xfed00000
.set OWNER, 0x485045540001
.set SAMPLE_COUNT, 8
.section .multiboot,"a"
.align 4
.long 0x1badb002, 3, -(0x1badb002+3)
.section .boot,"ax"
.code32
.global _start, protected32, long64, init_call, init_return, sample_call, sample_return
.global observe_counter, observe_counter_end, halt_forever, boot_flow_end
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
  mov $state_page,%edi
  mov $512,%ecx
  rep stosq
  mov $output_page,%edi
  mov $512,%ecx
  rep stosq
  mov $history,%edi
  mov $1024,%ecx
  rep stosq
  mov $boot_stack,%edi
  mov $64,%ecx
  rep stosq
  xor %eax,%eax
  mov $state_page,%edi
  mov $64,%ecx
  rep stosq
  mov $observer,%edi
  mov $512,%ecx
  rep stosq
  movabs $0x3153424f54455048,%rax
  mov %rax,observer
  movq $1,observer+8
  movq $1,observer+16
  movabs $COUNTER_SEED,%rax
  mov %rax,observer+24
  movabs $OWNER,%rax
  mov %rax,observer+32
  movq $SAMPLE_COUNT,observer+56
  mov %rsp,observer+176
  mov $HPET,%ebx
  mov (%rbx),%rax
  mov %rax,observer+64
  mov 16(%rbx),%rax
  mov %rax,observer+72
  test $3,%eax
  jnz fixture_failure
  mov 32(%rbx),%rax
  mov %rax,observer+88
  /* Legitimate test setup: seed while the hardware is disabled. */
  movabs $COUNTER_SEED,%rax
  mov %eax,240(%rbx)
  shr $32,%rax
  mov %eax,244(%rbx)
  mfence
  call observe_counter
  mov %rax,observer+80
  mov $observer+256,%edi
  call observe_timers
  mov $state_page,%edi
  mov $512,%esi
  movabs $OWNER,%rdx
  mov $HPET,%ecx
init_call:
  call f0
init_return:
  mov %rax,observer+40
  addq $1,observer+48
  test %rax,%rax
  jnz fixture_failure
  call observe_counter
  mov %rax,observer+96
  mov $HPET,%ebx
  mov (%rbx),%rax
  mov %rax,observer+104
  mov 16(%rbx),%rax
  mov %rax,observer+112
  mov 32(%rbx),%rax
  mov %rax,observer+120
  mov $state_page,%esi
  mov $observer+1024,%edi
  mov $64,%ecx
  rep movsq
  movq $2,observer+16
  movq $0,observer+128
sample_loop:
  mov observer+128,%rax
  imul $608,%rax,%rax
  add $history,%rax
  mov %rax,observer+240
  mov %rax,%rdi
  mov observer+128,%rax
  mov %rax,(%rdi)
  call observe_counter
  mov observer+240,%rdi
  mov %rax,16(%rdi)
  mov $state_page,%edi
  mov $512,%esi
  movabs $OWNER,%rdx
  mov $output_page+64,%ecx
  mov $64,%r8d
sample_call:
  call f1
sample_return:
  addq $1,observer+48
  mov observer+240,%rdi
  mov %rax,8(%rdi)
  test %rax,%rax
  jnz fixture_failure
  call observe_counter
  mov observer+240,%rdi
  mov %rax,24(%rdi)
  add $32,%rdi
  mov $output_page+64,%esi
  mov $8,%ecx
  rep movsq
  mov $state_page,%esi
  mov $64,%ecx
  rep movsq
  addq $1,observer+128
  cmpq $SAMPLE_COUNT,observer+128
  jb sample_loop
  mov $observer+512,%edi
  call observe_timers
  call observe_counter
  mov %rax,observer+232
  mov $HPET,%ebx
  mov 32(%rbx),%rax
  mov %rax,observer+208
  mov (%rbx),%rax
  mov %rax,observer+216
  mov 16(%rbx),%rax
  mov %rax,observer+224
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
  mov %rax,observer+768
  mov %rsp,observer+184
  lea init_call(%rip),%rax
  mov %rax,observer+192
  lea sample_call(%rip),%rax
  mov %rax,observer+200
  movq $4,observer+16
  jmp halt_forever
fixture_failure:
  mov %rax,observer+248
  movq $255,observer+16
halt_forever:
  cli
  hlt
  jmp halt_forever
boot_flow_end:
.align 16
/* Observer's own bounded coherent counter read; separate from HIA f0/f1. */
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
  jmp fixture_failure
counter_stable:
  shl $32,%rcx
  or %rcx,%rax
  ret
observe_counter_end:
.align 16
observe_timers:
  mov observer+64,%rcx
  shr $8,%rcx
  and $31,%ecx
  inc %ecx
  mov $HPET+256,%r9d
timer_observe_loop:
  mov (%r9),%rax
  mov %rax,(%rdi)
  add $32,%r9
  add $8,%rdi
  dec %ecx
  jnz timer_observe_loop
  ret
observe_timers_end:
.align 16
gdt:
/* Descriptor accessed bits are preset: loading SS must not alter immutable text. */
.quad 0, 0x00cf9b000000ffff, 0x00cf93000000ffff, 0x00af9b000000ffff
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
.section .state,"aw",@nobits
.global state_page
state_page: .zero 4096
.section .output,"aw",@nobits
.global output_page
output_page: .zero 4096
.section .history,"aw",@nobits
.global history
history: .zero 8192
.section .observer,"aw",@nobits
.global observer
observer: .zero 4096
.section .stack,"aw",@nobits
.global boot_stack,boot_top
boot_stack: .zero 65536
boot_top:
.section .note.GNU-stack,"",@progbits
