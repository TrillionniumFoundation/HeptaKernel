/* SPDX-License-Identifier: GPL-2.0-only
 * BSP-only component adoption. Both public stages restore RSP; other GPRs
 * may be clobbered. Never reuse permanent virtio DMA/device roots.
 */
.ifndef ADOPTION_CASE
.set ADOPTION_CASE,0
.endif
.set BOOT,0x45e000
.set CTL,0x4f3000
.set TRACE,0x4e3000
.set END,0x5de000
.set ROOT0,0x409000
.set ROOT1,0x410000
.set REF0,0x417000
.set REF1,0x41d000
.set RET0,0x423000
.set RET1,0x429000
.set FINAL0,0x42f000
.set FINAL1,0x435000
.set CFG,0x43b000
.set STATE,0x43b080
.set CLAIM,0x43c000
.set PAIR,0x443000
.set PWORK,0x450000
.set PCFG0,0x462000
.set PCFG1,0x462040
.set MINPUT,0x463000
.set MRECORD,0x49a000
.set RWORK,0x4dd000
.set RINPUT,0x501000
.set RRECORD,0x550000
.set EQ,0x4f4000
.set ER,0x4f4c18
.set RQ,0x4f5000
.set RR,0x4f5800
.set CONTEXT0,0x280000
.set CONTEXT1,0x2a0000
.set PAYLOAD,0x620000
.set PAYLOAD_BYTES,1339392
.set OWNER_BYTES,1336192
.ifndef DIRECTORY327_EMBEDDED
.section .multiboot,"a"
.balign 4
.long 0x1badb002,3,-(0x1badb002+3)
.section .data.boot,"aw"
.balign 8
mb_magic: .quad 0
mb_info: .quad 0
.section .text.boot,"ax"
.code32
.global _start
.type _start,@function
_start:
 cli
 cld
 movl %eax,mb_magic
 movl %ebx,mb_info
 movl $0x210000,%esp
 movl $0x3f0000,%edi
 xorl %eax,%eax
 movl $3072,%ecx
 rep stosl
 movl $0x3f1003,0x3f0000
 movl $0x3f2003,0x3f1000
 movl $0x3f2000,%edi
 xorl %ebx,%ebx
 movl $512,%ecx
.Lidentity:
 movl %ebx,%eax
 orl $0x83,%eax
 movl %eax,(%edi)
 movl $0,4(%edi)
 addl $0x200000,%ebx
 addl $8,%edi
 loop .Lidentity
 movl %cr4,%eax
 andl $~((1<<7)|(1<<12)|(1<<17)),%eax
 orl $(1<<5),%eax
 movl %eax,%cr4
 movl $0x3f0000,%eax
 movl %eax,%cr3
 movl $0xc0000080,%ecx
 rdmsr
 orl $((1<<8)|(1<<11)),%eax
 wrmsr
 lgdt boot_gdt_pointer
 movl %cr0,%eax
 orl $0x80010001,%eax
 movl %eax,%cr0
 ljmp $8,$_start64
.size _start,.-_start
.code64
.global _start64
.type _start64,@function
_start64:
 movw $16,%ax
 movw %ax,%ds
 movw %ax,%es
 movw %ax,%ss
 xorw %ax,%ax
 movw %ax,%fs
 movw %ax,%gs
 movl $0x210000,%esp
 xorq %rbp,%rbp
 cld
 movl $CTL,%edi
 movl $512,%ecx
 xorl %eax,%eax
 rep stosq
 movl $TRACE,%edi
 movl $8192,%ecx
 rep stosq
 movq mb_magic(%rip),%rdi
 movq mb_info(%rip),%rsi
 call directory327_diagnostic_main
 movq %rax,CTL+96
 testq %rax,%rax
 jne .Lfailed
 movq $1,CTL+112
 movl $directory327_done,%esi
 jmp .Lprint
.Lfailed:
 movl $directory327_failed,%esi
.Lprint:
 lodsb
 testb %al,%al
 je .Lhalt
 outb %al,$0xe9
 jmp .Lprint
.Lhalt:
 cli
 hlt
 jmp .Lhalt
.size _start64,.-_start64
.balign 8
boot_gdt:
 .quad 0,0x00af9a000000ffff,0x00cf92000000ffff
boot_gdt_end:
boot_gdt_pointer:
 .word boot_gdt_end-boot_gdt-1
 .long boot_gdt
directory327_done: .asciz "D327DONE\n"
directory327_failed: .asciz "D327FAIL\n"
.endif

/* Trace is written before/after the real direct call, without a helper call.
 * 128B: tag,args6,CR3,flags,result,CR3,flags,token_before,token_after,RSP,0.
 */
.macro HCALL id,target
 movq CTL+64,%r10
 shlq $7,%r10
 addq $TRACE,%r10
 movq $\id,0(%r10)
 movq %rdi,8(%r10)
 movq %rsi,16(%r10)
 movq %rdx,24(%r10)
 movq %rcx,32(%r10)
 movq %r8,40(%r10)
 movq %r9,48(%r10)
 movq %cr3,%r11
 movq %r11,56(%r10)
 pushfq
 popq %r11
 movq %r11,64(%r10)
 movq $-1,72(%r10)
 movq STATE+64,%r11
 movq %r11,96(%r10)
 addq $1,CTL+64
 call \target
 movq CTL+72,%r10
 shlq $7,%r10
 addq $TRACE,%r10
 movq %rax,72(%r10)
 movq %cr3,%r11
 movq %r11,80(%r10)
 pushfq
 popq %r11
 movq %r11,88(%r10)
 movq STATE+64,%r11
 movq %r11,104(%r10)
 movq %rsp,112(%r10)
 addq $1,CTL+72
.endm
.macro ZERO base,bytes
 movl $\base,%edi
 movl $(\bytes/8),%ecx
 xorl %eax,%eax
 rep stosq
.endm
.macro COPY destination,source,bytes
 movl $\destination,%edi
 movl $\source,%esi
 movl $(\bytes/8),%ecx
 rep movsq
.endm
.macro THREE a,an,b,bn,c,cn
 movl $\a,%edi
 movl $\an,%esi
 movl $\b,%edx
 movl $\bn,%ecx
 movl $\c,%r8d
 movl $\cn,%r9d
.endm
.macro TWO a,an,b,bn
 movl $\a,%edi
 movl $\an,%esi
 movl $\b,%edx
 movl $\bn,%ecx
 xorl %r8d,%r8d
 xorl %r9d,%r9d
.endm
.macro FOUR a,b,c,d
 movl $\a,%edi
 movl $\b,%esi
 movl $\c,%edx
 movl $\d,%ecx
 xorl %r8d,%r8d
 xorl %r9d,%r9d
.endm
.macro CURRENT root
 movl $\root,%eax
 movq %rax,%cr3
.endm
.macro SETQ address,value
 movabsq $\value,%rax
 movq %rax,\address
.endm
.macro RETINPUT phase
 SETQ RINPUT,3551430469906352968
 movq $1,RINPUT+8
 movq $320320,RINPUT+16
 movq $\phase,RINPUT+24
 movq $\phase,RINPUT+32
 movq $24576,RINPUT+40
 movq $2,RINPUT+48
 movq $0,RINPUT+56
 COPY RINPUT+64,MRECORD,271104
 COPY RINPUT+271168,ROOT0,24576
 COPY RINPUT+295744,ROOT1,24576
.endm
.macro PAGECONFIG address,root,copy,guard,context,slot
 movq $1,\address
 movq $0x100000,\address+8
 movq $END,\address+16
 movq $\root,\address+24
 movq $\copy,\address+32
 movq $\guard,\address+40
 movq $\context,\address+48
 movq $\slot,\address+56
.endm
.macro ZEROFRAMES domain
 movl $(\domain+128),%r10d
 movl $6,%r11d
.Lframes\@:
 movq (%r10),%rdi
 movl $512,%ecx
 xorl %eax,%eax
 rep stosq
 addq $8,%r10
 subq $1,%r11
 jnz .Lframes\@
.endm
.section .text.adoption,"ax"
.code64
.global directory327_boot_admit
.type directory327_boot_admit,@function
directory327_boot_admit:
 pushq %rbp
 movq %rsp,%rbp
 cmpq $0,CTL
 jne .Lboot_busy
 movq %rdi,CTL+16
 movq %rsi,CTL+24
 SETQ CTL,0x3141443732334448
 movq $1,CTL+8
 movq $ADOPTION_CASE,CTL+32
 movq %cr0,%rax
 movq %rax,CTL+160
 movq %cr4,%rax
 movq %rax,CTL+168
 movl $0xc0000080,%ecx
 rdmsr
 shlq $32,%rdx
 orq %rdx,%rax
 movq %rax,CTL+176
 ZERO BOOT,16384
 movq CTL+16,%rax
 movq %rax,BOOT
 movq CTL+24,%rax
 movq %rax,BOOT+8
 movq $0x100000,BOOT+16
 movq $END,BOOT+24
 THREE 0,1048576,END,4096,BOOT,16384
 HCALL 1,native_disk_boot_memory
 testq %rax,%rax
 jne .Lboot_exit
 ZERO EQ,3096
 ZERO ER,16
 ZERO RQ,1072
 ZERO RR,16
 movq $0x4000000,EQ
 movq $2048,EQ+8
 movq BOOT+48,%rax
 movq %rax,EQ+16
 imulq $3,%rax,%rcx
 movl $BOOT+3800,%esi
 movl $EQ+24,%edi
 rep movsq
 movl $EQ,%edi
 movq BOOT+48,%rsi
 imulq $24,%rsi,%rsi
 addq $24,%rsi
 movl $ER,%edx
 movl $16,%ecx
 xorl %r8d,%r8d
 xorl %r9d,%r9d
 HCALL 2,boot_native_e820
 testl %eax,%eax
 jne .Lboot_exit
 cmpq $0,ER
 jne .Lboot_io
 cmpq $2048,ER+8
 jne .Lboot_io
 movq $0x4000000,RQ
 movq $2048,RQ+8
 movq $0,RQ+16
 movq BOOT+56,%rax
 movq %rax,RQ+24
 imulq $2,%rax,%rcx
 movl $BOOT+10032,%esi
 movl $RQ+32,%edi
 rep movsq
 movl $RQ,%edi
 movq BOOT+56,%rsi
 shlq $4,%rsi
 addq $32,%rsi
 movl $RR,%edx
 movl $16,%ecx
 xorl %r8d,%r8d
 xorl %r9d,%r9d
 HCALL 3,boot_native_reservation
 testl %eax,%eax
 jne .Lboot_exit
 cmpq $0,RR
 jne .Lboot_io
 cmpq $2048,RR+8
 jne .Lboot_io
 movq $2,CTL+8
 xorl %eax,%eax
 jmp .Lboot_exit
.Lboot_busy:
 movq $-16,%rax
 jmp .Lboot_exit
.Lboot_io:
 movq $-5,%rax
.Lboot_exit:
 leave
 ret
.size directory327_boot_admit,.-directory327_boot_admit
.global directory327_adoption_prepare
.type directory327_adoption_prepare,@function
directory327_adoption_prepare:
 pushq %rbp
 movq %rsp,%rbp
 cmpq $2,CTL+8
 jne .Lprepare_busy
 movq $3,CTL+8
 /* Permanent DMA[400000,409000)/device[500000,501000) are omitted. */
 ZERO ROOT0,24704
 ZERO ROOT1,24704
 ZERO REF0,24576
 ZERO REF1,24576
 ZERO RET0,24576
 ZERO RET1,24576
 ZERO CFG,128
 ZERO STATE,256
 ZERO CLAIM,24640
 ZERO PAIR,49408
 ZERO PWORK,53504
 ZERO PCFG0,128
 ZERO MINPUT,221696
 ZERO MRECORD,271104
 ZERO RWORK,24576
 ZERO RINPUT,320320
 ZERO RRECORD,369728
 ZERO FINAL0,24576
 ZERO FINAL1,24576
 ZERO CONTEXT0,122880
 ZERO CONTEXT1,122880
 ZERO 0x2c0000,8192
 ZERO 0x2c3000,8192
 ZERO 0x2c2000,4096
 ZERO 0x2c5000,4096
 THREE BOOT,16384,PWORK,53504,PAIR,49408
 HCALL 4,native_default_task_pool_pair_init
 testq %rax,%rax
 jne .Lprepare_exit
 THREE BOOT,16384,PAIR,49408,PWORK,53504
 HCALL 5,native_default_task_pool_pair_validate
 testq %rax,%rax
 jne .Lprepare_exit
 COPY CONTEXT0+40960,PAIR+16640,16384
 COPY CONTEXT1+40960,PAIR+33024,16384
 TWO CONTEXT0+40960,16384,CONTEXT0+4096,4640
 HCALL 6,native_default_task_domain_owner_init
 testq %rax,%rax
 jne .Lprepare_exit
 TWO CONTEXT1+40960,16384,CONTEXT1+4096,4640
 HCALL 7,native_default_task_domain_owner_init
 testq %rax,%rax
 jne .Lprepare_exit
 TWO CONTEXT0+40960,16384,CONTEXT0+4096,4640
 HCALL 8,native_default_task_domain_owner_check
 testq %rax,%rax
 jne .Lprepare_exit
 TWO CONTEXT1+40960,16384,CONTEXT1+4096,4640
 HCALL 9,native_default_task_domain_owner_check
 testq %rax,%rax
 jne .Lprepare_exit
 THREE PAIR,49408,CONTEXT0+4096,4640,CONTEXT1+4096,4640
 HCALL 10,native_default_task_pair_owner_check
 testq %rax,%rax
 jne .Lprepare_exit
 ZEROFRAMES CONTEXT0+40960
 ZEROFRAMES CONTEXT1+40960
 movq $12,CTL+128
 PAGECONFIG PCFG0,ROOT0,0x2c0000,0x2c2000,CONTEXT0,0
 PAGECONFIG PCFG1,ROOT1,0x2c3000,0x2c5000,CONTEXT1,1
 THREE PCFG0,64,CONTEXT0,65600,ROOT0,24704
 HCALL 11,native_default_task_domain_paging_init
 testq %rax,%rax
 jne .Lprepare_exit
 THREE PCFG1,64,CONTEXT1,65600,ROOT1,24704
 HCALL 12,native_default_task_domain_paging_init
 testq %rax,%rax
 jne .Lprepare_exit
 THREE PCFG0,64,CONTEXT0,65600,ROOT0,24704
 HCALL 13,native_default_task_domain_paging_check
 testq %rax,%rax
 jne .Lprepare_exit
 THREE PCFG1,64,CONTEXT1,65600,ROOT1,24704
 HCALL 14,native_default_task_domain_paging_check
 testq %rax,%rax
 jne .Lprepare_exit
 /* Actual original table entries for 64..72MiB, in both roots. */
 movl $ROOT0+8448,%esi
 movl $ROOT1+8448,%edi
 movl $4,%ecx
 movq $0x4000083,%rax
.Limage_tables:
 cmpq %rax,(%rsi)
 jne .Lprepare_io
 cmpq %rax,(%rdi)
 jne .Lprepare_io
 addq $0x200000,%rax
 addq $8,%rsi
 addq $8,%rdi
 subq $1,%rcx
 jnz .Limage_tables
 movq $8,CTL+144
 movl $PAYLOAD,%edi
 movl $(PAYLOAD_BYTES/8),%ecx
 movabsq $0x5c5c5c5c5c5c5c5c,%rax
 rep stosq
 movl $0x61f000,%edi
 movl $512,%ecx
 rep stosq
 movl $0x767000,%edi
 movl $512,%ecx
 rep stosq
 THREE BOOT,16384,CLAIM,24640,PAYLOAD,PAYLOAD_BYTES
 HCALL 15,native_disk_init_directory_workspace327_claim
 testq %rax,%rax
 jne .Lprepare_exit
 movl $PAYLOAD,%edi
 movl $(PAYLOAD_BYTES/8),%ecx
 xorl %eax,%eax
.Lzero_scan:
 cmpq %rax,(%rdi)
 jne .Lprepare_io
 addq $8,%rdi
 subq $1,%rcx
 jnz .Lzero_scan
 movq $PAYLOAD_BYTES,CTL+120
 COPY MINPUT,BOOT,16384
 COPY MINPUT+16384,CLAIM+64,24576
 COPY MINPUT+40960,PCFG0,64
 COPY MINPUT+41024,CONTEXT0,65600
 COPY MINPUT+106624,ROOT0,24704
 COPY MINPUT+131328,PCFG1,64
 COPY MINPUT+131392,CONTEXT1,65600
 COPY MINPUT+196992,ROOT1,24704
 THREE MINPUT,221696,MRECORD,271104,RWORK,24576
 HCALL 16,native_directory_workspace327_mapping_prepare
 testq %rax,%rax
 jne .Lprepare_exit
 THREE MINPUT,221696,MRECORD,271104,RWORK,24576
 HCALL 17,native_directory_workspace327_mapping_check
 testq %rax,%rax
 jne .Lprepare_exit
 RETINPUT 0
 TWO RINPUT,320320,RWORK,24576
 HCALL 18,native_directory_workspace327_retirement_check
 testq %rax,%rax
 jne .Lprepare_exit
 COPY REF0,ROOT0,24576
 COPY REF1,ROOT1,24576
 COPY RET0,ROOT0,24576
 COPY RET1,ROOT1,24576
 ZERO RET0+12416,40
 ZERO RET1+12416,40
.if ADOPTION_CASE==1
 movl $5,%ecx
 movl $ROOT0+12416,%edi
 movl $ROOT1+12416,%esi
.Linject_ad:
 orq $96,(%rdi)
 orq $96,(%rsi)
 addq $8,%rdi
 addq $8,%rsi
 subq $1,%rcx
 jnz .Linject_ad
.endif
.if ADOPTION_CASE==2
 xorq $2,RET0+8320
.endif
 CURRENT ROOT0
.if ADOPTION_CASE==3
 FOUR ROOT1,REF1,RET1,END
.else
 FOUR ROOT0,REF0,RET0,END
.endif
 HCALL 20,directory327_alias_retire
 testq %rax,%rax
 jne .Lprepare_exit
 CURRENT ROOT1
 FOUR ROOT1,REF1,RET1,END
 HCALL 21,directory327_alias_retire
 testq %rax,%rax
 jne .Lprepare_exit
 RETINPUT 1
 TWO RINPUT,320320,RWORK,24576
 HCALL 22,native_directory_workspace327_retirement_check
 testq %rax,%rax
 jne .Lprepare_exit
 THREE RINPUT,320320,RRECORD,369728,RWORK,24576
 HCALL 23,native_directory_workspace327_retirement_prepare
 testq %rax,%rax
 jne .Lprepare_exit
 THREE RINPUT,320320,RRECORD,369728,RWORK,24576
 HCALL 24,native_directory_workspace327_retirement_validate
 testq %rax,%rax
 jne .Lprepare_exit
 /* Bind privileged before to the exact validated phase-1 snapshot,
  * not the pre-retirement proposal. Actual hardware may add A/D bits. */
 COPY RET0,RRECORD+271424,24576
 COPY RET1,RRECORD+296000,24576
 COPY FINAL0,RRECORD+320576,24576
 COPY FINAL1,RRECORD+345152,24576
 CURRENT ROOT0
 FOUR ROOT0,RET0,FINAL0,END
 HCALL 25,directory327_activate
 testq %rax,%rax
 jne .Lprepare_exit
 CURRENT ROOT1
 FOUR ROOT1,RET1,FINAL1,END
 HCALL 26,directory327_activate
 testq %rax,%rax
 jne .Lprepare_exit
 RETINPUT 2
 TWO RINPUT,320320,RWORK,24576
 HCALL 27,native_directory_workspace327_retirement_check
 testq %rax,%rax
 jne .Lprepare_exit
 COPY CFG,directory327_lease_config,128
 CURRENT ROOT0
 FOUR CFG,STATE,0,0
 HCALL 28,directory327_lease
 testq %rax,%rax
 jne .Lprepare_exit
 cmpq $0,STATE+64
 jne .Lprepare_io
 movq $4,CTL+8
 jmp .Lprepare_exit
.Lprepare_busy:
 movq $-16,%rax
 jmp .Lprepare_exit
.Lprepare_io:
 movq $-5,%rax
.Lprepare_exit:
 movq %rax,CTL+96
 cmpq $13,%rax
 jne .Lprepare_not_poison
 movq $1,CTL+104
.Lprepare_not_poison:
 leave
 ret
.size directory327_adoption_prepare,.-directory327_adoption_prepare
.ifndef DIRECTORY327_EMBEDDED
.global directory327_lease_diagnostics
.type directory327_lease_diagnostics,@function
directory327_lease_diagnostics:
 pushq %rbp
 movq %rsp,%rbp
 cmpq $4,CTL+8
 jne .Ldiag_io
 movl $PAYLOAD,%edi
 movl $(PAYLOAD_BYTES/8),%ecx
 movabsq $0xa5a5a5a5a5a5a5a5,%rax
 rep stosq
 CURRENT ROOT0
 FOUR CFG,STATE,0,1
 HCALL 40,directory327_lease
 cmpq $0,%rax
 jne .Ldiag_io
 CURRENT ROOT0
 FOUR CFG,STATE,1,2
 HCALL 41,directory327_lease
 cmpq $0,%rax
 jne .Ldiag_io
/* Damage only the inactive bound root while root 0 holds its lease.
 * The caller restores the exact untouched word before ever loading root 1. */
.if ADOPTION_CASE>=4
 .if ADOPTION_CASE==4
  .set DAMAGE_INDEX,1568
 .elseif ADOPTION_CASE==5
  .set DAMAGE_INDEX,1567
 .elseif ADOPTION_CASE==6
  .set DAMAGE_INDEX,1552
 .else
  .error "unknown lease damage case"
 .endif
 movq ROOT1+DAMAGE_INDEX*8,%r10
 movq %r10,CTL+184
 movq $DAMAGE_INDEX,CTL+192
 xorq $1,%r10
 movq %r10,CTL+200
 movq %r10,ROOT1+DAMAGE_INDEX*8
 FOUR CFG,STATE,1,2
 HCALL 51,directory327_lease
 cmpq $-5,%rax
 jne .Ldiag_io
 cmpq $1,STATE+64
 jne .Ldiag_io
 movq CTL+184,%r10
 movq %r10,ROOT1+DAMAGE_INDEX*8
 FOUR CFG,STATE,1,2
 HCALL 52,directory327_lease
 cmpq $0,%rax
 jne .Ldiag_io
 cmpq $1,STATE+64
 jne .Ldiag_io
.endif
 CURRENT ROOT1
 FOUR CFG,STATE,1,2
 HCALL 42,directory327_lease
 cmpq $-11,%rax
 jne .Ldiag_io
 cmpq $1,STATE+64
 jne .Ldiag_io
 CURRENT ROOT1
 FOUR CFG,STATE,1,3
 HCALL 43,directory327_lease
 cmpq $-11,%rax
 jne .Ldiag_io
 cmpq $1,STATE+64
 jne .Ldiag_io
 CURRENT ROOT0
 FOUR CFG,STATE,1,3
 HCALL 44,directory327_lease
 cmpq $0,%rax
 jne .Ldiag_io
 CURRENT ROOT0
 FOUR CFG,STATE,0,1
 HCALL 45,directory327_lease
 cmpq $-11,%rax
 jne .Ldiag_io
 CURRENT ROOT1
 FOUR CFG,STATE,4,1
 HCALL 46,directory327_lease
 cmpq $0,%rax
 jne .Ldiag_io
 CURRENT ROOT1
 FOUR CFG,STATE,7,2
 HCALL 47,directory327_lease
 cmpq $0,%rax
 jne .Ldiag_io
 CURRENT ROOT0
 FOUR CFG,STATE,7,2
 HCALL 48,directory327_lease
 cmpq $-11,%rax
 jne .Ldiag_io
 CURRENT ROOT1
 FOUR CFG,STATE,7,3
 HCALL 49,directory327_lease
 cmpq $0,%rax
 jne .Ldiag_io
 CURRENT ROOT0
 FOUR CFG,STATE,0,0
 HCALL 50,directory327_lease
 cmpq $-16,%rax
 jne .Ldiag_io
 cmpq $8,STATE+64
 jne .Ldiag_io
 movl $PAYLOAD,%edi
 movl $(PAYLOAD_BYTES/8),%ecx
 movabsq $0xa5a5a5a5a5a5a5a5,%rax
.Lpattern_scan:
 cmpq %rax,(%rdi)
 jne .Ldiag_io
 addq $8,%rdi
 subq $1,%rcx
 jnz .Lpattern_scan
 movq $PAYLOAD_BYTES,CTL+136
 movq $5,CTL+8
 xorl %eax,%eax
 jmp .Ldiag_exit
.Ldiag_io:
 movq $-5,%rax
.Ldiag_exit:
 leave
 ret
.size directory327_lease_diagnostics,.-directory327_lease_diagnostics
.global directory327_diagnostic_main
.type directory327_diagnostic_main,@function
directory327_diagnostic_main:
 pushq %rbp
 movq %rsp,%rbp
 call directory327_boot_admit
 testq %rax,%rax
 jne .Lmain_exit
 call directory327_adoption_prepare
 testq %rax,%rax
 jne .Lmain_exit
 call directory327_lease_diagnostics
.Lmain_exit:
 leave
 ret
.size directory327_diagnostic_main,.-directory327_diagnostic_main
.endif
.section .rodata.adoption,"a"
.balign 8
directory327_lease_config:
 .quad 0x3143373233444b48,1,END,ROOT0,ROOT1,FINAL0,FINAL1,CLAIM
 .quad PAYLOAD,PAYLOAD_BYTES,OWNER_BYTES,0x61f000,0x767000,STATE,0,0
.section .note.GNU-stack,"",@progbits
