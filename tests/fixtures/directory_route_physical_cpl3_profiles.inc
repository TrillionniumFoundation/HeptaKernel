/* SPDX-License-Identifier: GPL-2.0-only
 * Independent physical lease/CPL3 selected-arm candidate, not legacy VFS test. */
.set DISK,0x800000
.set DISK_BYTES,4194304
.set COPY_BASE,0x600000
.set ROUTE_STAGE,CONTEXT0+66016
.set ROUTE_CONTROL,CTL+256
.section .text.route,"ax"
.global directory_route_load_user,directory327_route_main
.type directory_route_load_user,@function
directory_route_load_user:
 pushq %rbp
 movq %rsp,%rbp
 /* Actual domain-owner record frame 0, already zeroed by native pool setup. */
 movq CONTEXT0+40960+128,%rdi
 leaq directory_route_user(%rip),%rsi
 movl $directory_route_user_end-directory_route_user,%ecx
 rep movsb
 xorl %eax,%eax
 leave
 ret
.size directory_route_load_user,.-directory_route_load_user

.type directory327_route_main,@function
directory327_route_main:
 pushq %rbp
 movq %rsp,%rbp
 call directory327_boot_admit
 testq %rax,%rax
 jne .Lroute_main_return
 call directory327_adoption_prepare
 testq %rax,%rax
 jne .Lroute_main_return
 cmpq $4,CTL+8
 jne fatal_status
 CURRENT ROOT0
 /* Read-only ext2 device snapshot into the original 4MiB disk region. */
 movl $DISK,%edi
 movl $DISK_BYTES,%esi
 xorl %edx,%edx
 movl $(DISK_BYTES/512),%ecx
 movl $1000000,%r8d
 HCALL 60,native_ext2_snapshot
 testq %rax,%rax
 jne fatal_status
 /* FD canonical initialization lives within the lease, no outside write. */
 FOUR CFG,STATE,0,1
 HCALL 61,directory327_lease
 testq %rax,%rax
 jne fatal_status
 COPY PAYLOAD+704,directory_route_initial_canonical,8992
 movl $DISK,%edi
 movl $DISK_BYTES,%esi
 movl $PAYLOAD,%edx
 movl $OWNER_BYTES,%ecx
 movl $ROUTE_STAGE,%r8d
 movl $4096,%r9d
 HCALL 62,native_ext2_dir_fd_init
 testq %rax,%rax
 jne fatal_status
 movq $0,PAYLOAD
 movq $2,PAYLOAD+24
 movq $0,PAYLOAD+32
 movq $0,PAYLOAD+40
 movl $DISK,%edi
 movl $DISK_BYTES,%esi
 movl $PAYLOAD,%edx
 movl $OWNER_BYTES,%ecx
 movl $ROUTE_STAGE,%r8d
 movl $4096,%r9d
 HCALL 63,native_ext2_dir_fd_open
 testq %rax,%rax
 jne fatal_status
 .ifdef DIRECTORY_ROUTE_DUP
 movq $32,PAYLOAD
 movq $0,PAYLOAD+24
 movq $0,PAYLOAD+32
 movq $0,PAYLOAD+40
 movl $DISK,%edi
 movl $DISK_BYTES,%esi
 movl $PAYLOAD,%edx
 movl $OWNER_BYTES,%ecx
 movl $ROUTE_STAGE,%r8d
 movl $4096,%r9d
 HCALL 76,native_ext2_dir_fd_dispatch
 cmpq $1,%rax
 jne fatal_status
 .endif
 .ifdef DIRECTORY_ROUTE_TRANSFER_CONTROLS
 call directory_route_transfer_controls
 testq %rax,%rax
 jne fatal_status
 .endif
 FOUR CFG,STATE,1,3
 HCALL 64,directory327_lease
 testq %rax,%rax
 jne fatal_status
 cmpq $4,STATE+64
 jne fatal_status
 /* Only now publish route-enable in actual protected resident control. */
 movq $1,directory_route_enable(%rip)
 lgdt directory_route_gdt_ptr(%rip)
 leaq directory_route_idt(%rip),%rdi
 leaq fatal_status(%rip),%rsi
 movl $256,%ecx
.Lroute_idt:
 movw %si,0(%rdi)
 movw $0x18,2(%rdi)
 movw $0x8e00,4(%rdi)
 movq %rsi,%rax
 shrq $16,%rax
 movw %ax,6(%rdi)
 shrq $16,%rax
 movl %eax,8(%rdi)
 movl $0,12(%rdi)
 addq $16,%rdi
 loop .Lroute_idt
 lidt directory_route_idt_ptr(%rip)
 movb $0xff,%al
 outb %al,$0x21
 outb %al,$0xa1
 leaq directory_route_capture_descriptor(%rip),%rdi
 leaq syscall_callback(%rip),%rsi
 movl $0x260000,%edx
 leaq directory_route_gdt(%rip),%rcx
 leaq native_dir_cpl3_capture(%rip),%r8
 HCALL 65,native_disk_init_syscall_start
 testq %rax,%rax
 jne fatal_status
 movl $0x40000000,%edi
 movl $0x43,%esi
 movl $0x202,%edx
 movl $0x40002ff0,%ecx
 movl $0x3b,%r8d
 call native_dir_cpl3_iret
 jmp fatal_status
.Lroute_main_return:
 leave
 ret
.size directory327_route_main,.-directory327_route_main

/* Explicit privileged refusal controls. All mutations are confined to
 * the separate fixture while root 0 holds its actual lease. They restore
 * exact source values before ordinary route use and never access a damaged VA. */
.ifdef DIRECTORY_ROUTE_TRANSFER_CONTROLS
.set CONTROL_PLAN,CTL+1024
.set CONTROL_REQUEST,CTL+1280
.set CONTROL_STAGE,0x2d0000
.set ACTIVE_DATA_PTE,ROOT0+20480+32
.type directory_route_transfer_controls,@function
directory_route_transfer_controls:
 pushq %rbp
 movq %rsp,%rbp
 ZERO CONTROL_PLAN,192
 ZERO CONTROL_REQUEST,64
 SETQ CONTROL_REQUEST,3544386032320727880
 movq $1,CONTROL_REQUEST+8
 movq $1,CONTROL_REQUEST+16
 movq $0x40004200,CONTROL_REQUEST+24
 movq $64,CONTROL_REQUEST+32
 movl $CONTROL_STAGE,%edi
 movl $512,%ecx
 movabsq $0x6b6b6b6b6b6b6b6b,%rax
 rep stosq
 THREE CONTROL_REQUEST,64,CONTEXT0,65600,CONTROL_PLAN,192
 HCALL 70,native_disk_init_usercopy_plan
 testq %rax,%rax
 jne .Lcontrol_exit
 /* Wrong magic: full -EINVAL, no transfer. */
 xorq $1,CONTROL_PLAN
 THREE CONTROL_PLAN,192,CONTEXT0,65600,CONTROL_STAGE,4096
 HCALL 71,native_disk_init_usercopy
directory_transfer_control_71_returned:
 cmpq $-22,%rax
 jne .Lcontrol_failed
 xorq $1,CONTROL_PLAN
 call directory_route_control_preserved
 testq %rax,%rax
 jne .Lcontrol_exit
 /* Wrong current generation: original stable check, no transfer. */
 addq $1,CONTROL_PLAN+56
 THREE CONTROL_PLAN,192,CONTEXT0,65600,CONTROL_STAGE,4096
 HCALL 72,native_disk_init_usercopy
directory_transfer_control_72_returned:
 cmpq $-5,%rax
 jne .Lcontrol_failed
 subq $1,CONTROL_PLAN+56
 call directory_route_control_preserved
 testq %rax,%rax
 jne .Lcontrol_exit
 /* Stale physical PTE, not merely a stale serialized plan. */
 movq ACTIVE_DATA_PTE,%rax
 movq %rax,CTL+1360
 xorq $2,ACTIVE_DATA_PTE
 THREE CONTROL_PLAN,192,CONTEXT0,65600,CONTROL_STAGE,4096
 HCALL 73,native_disk_init_usercopy
directory_transfer_control_73_returned:
 cmpq $-5,%rax
 jne .Lcontrol_failed
 movq CTL+1360,%rax
 movq %rax,ACTIVE_DATA_PTE
 call directory_route_control_preserved
 testq %rax,%rax
 jne .Lcontrol_exit
 /* Foreign actual other-domain frame with matching altered live PTE and
  * matching plan record: owner/domain comparison must still refuse. */
 movq CONTROL_PLAN+72,%rax
 movq %rax,CTL+1368
 movq CONTROL_PLAN+120,%rax
 movq %rax,CTL+1376
 movq CONTEXT1+40960+144,%rax
 movq %rax,CTL+1384
 movq %rax,CONTROL_PLAN+72
 movabsq $0x8000000000000007,%r10
 orq %r10,%rax
 movq %rax,CONTROL_PLAN+120
 movq %rax,ACTIVE_DATA_PTE
 THREE CONTROL_PLAN,192,CONTEXT0,65600,CONTROL_STAGE,4096
 HCALL 74,native_disk_init_usercopy
directory_transfer_control_74_returned:
 cmpq $-5,%rax
 jne .Lcontrol_failed
 movq CTL+1360,%rax
 movq %rax,ACTIVE_DATA_PTE
 movq CTL+1368,%rax
 movq %rax,CONTROL_PLAN+72
 movq CTL+1376,%rax
 movq %rax,CONTROL_PLAN+120
 call directory_route_control_preserved
 testq %rax,%rax
 jne .Lcontrol_exit
 FOUR CFG,STATE,1,2
 HCALL 75,directory327_lease
 testq %rax,%rax
 jne .Lcontrol_exit
 movq $4,CTL+1392
 jmp .Lcontrol_exit
.Lcontrol_failed:
 movq $-5,%rax
.Lcontrol_exit:
 leave
 ret
.size directory_route_transfer_controls,.-directory_route_transfer_controls
.type directory_route_control_preserved,@function
directory_route_control_preserved:
 pushq %rbp
 movq %rsp,%rbp
 movl $CONTROL_STAGE,%edi
 movl $512,%ecx
 movabsq $0x6b6b6b6b6b6b6b6b,%rax
.Lcontrol_stage:
 cmpq %rax,(%rdi)
 jne .Lcontrol_bad
 addq $8,%rdi
 subq $1,%rcx
 jnz .Lcontrol_stage
 movq CONTEXT0+40960+144,%rdi
 movq CONTEXT1+40960+144,%rsi
 movl $512,%ecx
.Lcontrol_pages:
 cmpq $0,(%rdi)
 jne .Lcontrol_bad
 cmpq $0,(%rsi)
 jne .Lcontrol_bad
 addq $8,%rdi
 addq $8,%rsi
 subq $1,%rcx
 jnz .Lcontrol_pages
 cmpq $1,STATE+64
 jne .Lcontrol_bad
 xorl %eax,%eax
 jmp .Lcontrol_check_exit
.Lcontrol_bad:
 movq $-5,%rax
.Lcontrol_check_exit:
 leave
 ret
.size directory_route_control_preserved,.-directory_route_control_preserved
.endif

directory_route_terminal:
 movq $1,ROUTE_CONTROL+32
 movq $0,ROUTE_CONTROL+40
 movl $directory_route_done_text,%esi
 jmp directory_route_print
process_exit:
 jmp fatal_status
fatal_status:
 movq %rax,ROUTE_CONTROL+40
 movl $directory_route_fail_text,%esi
directory_route_print:
 lodsb
 testb %al,%al
 je .Lroute_halt
 outb %al,$0xe9
 jmp directory_route_print
.Lroute_halt:
 cli
 hlt
 jmp .Lroute_halt

.section .rodata.route,"a"
.balign 8
directory_route_gdt:
 .quad 0,0x00af9b000000ffff,0x00cf93000000ffff,0x00af9b000000ffff
 .quad 0,0,0x00cf9b000000ffff,0x00cff3000000ffff,0x00affb000000ffff
directory_route_gdt_ptr: .word 71
 .quad directory_route_gdt
directory_route_idt_ptr: .word 4095
 .quad directory_route_idt
.balign 16
directory_route_capture_descriptor: .quad syscall_callback,0x260000
directory_route_done_text: .asciz "D327ROUTEDONE\n"
directory_route_fail_text: .asciz "D327ROUTEFAIL\n"
.balign 8
directory_route_initial_canonical:
 .incbin "canonical.bin"
/* User program stores actual returned RAX in its own real data mapping.
 * No expected result is embedded, and it runs without I/O privilege. */
directory_route_user:
 .ifdef DIRECTORY_ROUTE_PROFILE
 .incbin "profile_user.bin"
 .else
 movl $217,%eax
 xorl %edi,%edi
 movl $0x40004000,%esi
 movl $4096,%edx
 syscall
 movabsq $0x40004f00,%r12
 movq %rax,0(%r12)
 movabsq $0x1000000d9,%rax
 xorl %edi,%edi
 movl $0x40004000,%esi
 movl $4096,%edx
 syscall
 movq %rax,8(%r12)
 movl $217,%eax
 movl $999,%edi
 movl $0x40004000,%esi
 movl $4096,%edx
 syscall
 movq %rax,16(%r12)
 movl $0x7fff1234,%eax
 syscall
 ud2
 .endif
directory_route_user_end:
