	.file	"harness.c"
	.text
	.section	.rodata.str1.8,"aMS",@progbits,1
	.align 8
.LC0:
	.string	"{\"schema\":\"heptakernel.percpu-views-native-failure.v1\",\"status\":\"FAILED\",\"record\":%u,\"message\":\"%s\"}\n"
	.text
	.p2align 4
	.type	fail, @function
fail:
.LFB23:
	.cfi_startproc
	subq	$8, %rsp
	.cfi_def_cfa_offset 16
	movq	%rdi, %rcx
	movl	current_record(%rip), %edx
	xorl	%eax, %eax
	movq	stderr(%rip), %rdi
	movl	$.LC0, %esi
	call	fprintf
	movl	$2, %edi
	call	exit
	.cfi_endproc
.LFE23:
	.size	fail, .-fail
	.section	.rodata.str1.1,"aMS",@progbits,1
.LC1:
	.string	"original stdout write failed"
	.text
	.p2align 4
	.type	hex_bytes, @function
hex_bytes:
.LFB27:
	.cfi_startproc
	testq	%rsi, %rsi
	je	.L17
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	leaq	(%rdi,%rsi), %rbp
	pushq	%rbx
	.cfi_def_cfa_offset 24
	.cfi_offset 3, -24
	movq	%rdi, %rbx
	subq	$8, %rsp
	.cfi_def_cfa_offset 32
	.p2align 4
	.p2align 3
.L8:
	movzbl	(%rbx), %eax
	movq	stdout(%rip), %rsi
	shrb	$4, %al
	andl	$15, %eax
	movsbl	digits.0(%rax), %edi
	call	putc
	cmpl	$-1, %eax
	je	.L7
	movzbl	(%rbx), %eax
	movq	stdout(%rip), %rsi
	andl	$15, %eax
	movsbl	digits.0(%rax), %edi
	call	putc
	cmpl	$-1, %eax
	je	.L7
	addq	$1, %rbx
	cmpq	%rbp, %rbx
	jne	.L8
	addq	$8, %rsp
	.cfi_def_cfa_offset 24
	popq	%rbx
	.cfi_def_cfa_offset 16
	popq	%rbp
	.cfi_def_cfa_offset 8
	ret
.L17:
	.cfi_restore 3
	.cfi_restore 6
	ret
.L7:
	.cfi_def_cfa_offset 32
	.cfi_offset 3, -24
	.cfi_offset 6, -16
	movl	$.LC1, %edi
	call	fail
	.cfi_endproc
.LFE27:
	.size	hex_bytes, .-hex_bytes
	.section	.rodata.str1.1
.LC2:
	.string	"guarded mmap failed"
	.section	.rodata.str1.8
	.align 8
.LC3:
	.string	"whole mapping snapshot allocation failed"
	.section	.rodata.str1.1
.LC4:
	.string	"initial mprotect failed"
	.text
	.p2align 4
	.type	make_region, @function
make_region:
.LFB28:
	.cfi_startproc
	pushq	%r15
	.cfi_def_cfa_offset 16
	.cfi_offset 15, -16
	xorl	%r9d, %r9d
	xorl	%edx, %edx
	movl	$-1, %r8d
	pushq	%r14
	.cfi_def_cfa_offset 24
	.cfi_offset 14, -24
	movl	$34, %ecx
	pushq	%r13
	.cfi_def_cfa_offset 32
	.cfi_offset 13, -32
	movl	%esi, %r13d
	pushq	%r12
	.cfi_def_cfa_offset 40
	.cfi_offset 12, -40
	pushq	%rbp
	.cfi_def_cfa_offset 48
	.cfi_offset 6, -48
	movq	%rdi, %rbp
	xorl	%edi, %edi
	pushq	%rbx
	.cfi_def_cfa_offset 56
	.cfi_offset 3, -56
	subq	$8, %rsp
	.cfi_def_cfa_offset 64
	movq	page_bytes(%rip), %rbx
	leaq	(%rbx,%rbx,2), %rsi
	call	mmap
	cmpq	$-1, %rax
	je	.L25
	movq	%rbx, %rdi
	movq	%rax, %r12
	leaq	(%rax,%rbx), %r15
	call	malloc
	movq	%rax, %r14
	testq	%rax, %rax
	je	.L26
	movl	$3, %edx
	movq	%rbx, %rsi
	movq	%r15, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L27
	movzbl	%r13b, %esi
	movq	%rbx, %rdx
	movq	%r15, %rdi
	call	memset
	movq	%rbx, %rdx
	movq	%r15, %rsi
	movq	%r14, %rdi
	call	memcpy
	movq	%r12, 0(%rbp)
	movq	%rbp, %rax
	movq	%r15, 8(%rbp)
	movq	%r14, 16(%rbp)
	movq	%rbx, 24(%rbp)
	movl	$3, 32(%rbp)
	addq	$8, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 56
	popq	%rbx
	.cfi_def_cfa_offset 48
	popq	%rbp
	.cfi_def_cfa_offset 40
	popq	%r12
	.cfi_def_cfa_offset 32
	popq	%r13
	.cfi_def_cfa_offset 24
	popq	%r14
	.cfi_def_cfa_offset 16
	popq	%r15
	.cfi_def_cfa_offset 8
	ret
.L25:
	.cfi_restore_state
	movl	$.LC2, %edi
	call	fail
.L27:
	movl	$.LC4, %edi
	call	fail
.L26:
	movl	$.LC3, %edi
	call	fail
	.cfi_endproc
.LFE28:
	.size	make_region, .-make_region
	.section	.rodata.str1.1
.LC5:
	.string	"backing"
.LC6:
	.string	"alias"
.LC7:
	.string	"output-permission"
.LC8:
	.string	"input-permission"
	.text
	.p2align 4
	.type	checked_call, @function
checked_call:
.LFB35:
	.cfi_startproc
	movq	%rdx, %rax
	movq	%rcx, %rdx
	movq	(%rsi), %rcx
	testq	%rcx, %rcx
	je	.L38
	movq	16(%rsi), %r9
	movq	24(%rcx), %r8
	cmpq	%r9, %r8
	jb	.L38
	movq	24(%rsi), %r10
	subq	%r9, %r8
	cmpq	%r10, %r8
	jb	.L38
	movq	8(%rsi), %r11
	addq	8(%rcx), %r9
	cmpq	%r9, %r11
	jne	.L38
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	movq	%r11, %rbp
	pushq	%rbx
	.cfi_def_cfa_offset 24
	.cfi_offset 3, -24
	addq	%r10, %rbp
	jc	.L43
	movq	(%rax), %rbx
	testq	%rbx, %rbx
	je	.L43
	movq	16(%rax), %r8
	movq	24(%rbx), %rsi
	cmpq	%r8, %rsi
	jb	.L43
	movq	24(%rax), %r9
	subq	%r8, %rsi
	cmpq	%r9, %rsi
	jb	.L43
	movq	8(%rax), %rsi
	addq	8(%rbx), %r8
	cmpq	%r8, %rsi
	jne	.L43
	movq	%rsi, %rax
	addq	%r9, %rax
	jc	.L43
	testb	$1, 32(%rcx)
	je	.L60
	testb	$2, 32(%rbx)
	je	.L46
	testq	%r10, %r10
	je	.L34
	testq	%r9, %r9
	je	.L34
	cmpq	%rax, %r11
	jnb	.L34
	movl	$.LC6, %eax
	cmpq	%rbp, %rsi
	jnb	.L34
.L29:
	movq	%rax, (%rdx)
	movl	$-1, %eax
	popq	%rbx
	.cfi_def_cfa_offset 16
	addq	$1, refusals(%rip)
	popq	%rbp
	.cfi_def_cfa_offset 8
	ret
	.p2align 4,,10
	.p2align 3
.L38:
	.cfi_restore 3
	.cfi_restore 6
	movl	$.LC5, %eax
	addq	$1, refusals(%rip)
	movq	%rax, (%rdx)
	movl	$-1, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L34:
	.cfi_def_cfa_offset 24
	.cfi_offset 3, -24
	.cfi_offset 6, -16
	movl	%edi, %eax
	movq	$0, (%rdx)
	movq	%r9, %rcx
	movq	%rsi, %rdx
	addq	$1, per_operation(,%rax,8)
	movq	%r10, %rsi
	popq	%rbx
	.cfi_remember_state
	.cfi_restore 3
	.cfi_def_cfa_offset 16
	movq	%r11, %rdi
	addq	$1, entries(%rip)
	movq	functions(,%rax,8), %rax
	popq	%rbp
	.cfi_restore 6
	.cfi_def_cfa_offset 8
	jmp	*%rax
	.p2align 4,,10
	.p2align 3
.L43:
	.cfi_restore_state
	movl	$.LC5, %eax
	jmp	.L29
	.p2align 4,,10
	.p2align 3
.L60:
	movl	$.LC8, %eax
	jmp	.L29
	.p2align 4,,10
	.p2align 3
.L46:
	movl	$.LC7, %eax
	jmp	.L29
	.cfi_endproc
.LFE35:
	.size	checked_call, .-checked_call
	.section	.rodata.str1.1
.LC9:
	.string	"fixed view placement"
.LC10:
	.string	"mprotect failed"
	.section	.rodata.str1.8
	.align 8
.LC11:
	.string	"one allowed original target entry"
	.align 8
.LC12:
	.string	"complete readonly input mapping changed"
	.align 8
.LC13:
	.string	"output canary outside the declared view changed"
	.align 8
.LC14:
	.string	"{\"kind\":\"call\",\"record\":%u,\"stage\":%u,\"operation\":%u,\"placement\":%u,\"input_hex\":\""
	.section	.rodata.str1.1
.LC15:
	.string	"stdout row prefix"
	.section	.rodata.str1.8
	.align 8
.LC16:
	.string	"\",\"output_bytes\":%zu,\"output_hex\":\""
	.section	.rodata.str1.1
.LC17:
	.string	"stdout row shape"
	.section	.rodata.str1.8
	.align 8
.LC18:
	.string	"\",\"status\":%u,\"target_entries\":1,\"input_preserved\":true,\"output_outside_preserved\":true,\"mprotect_input_readonly\":true,\"guard_pages\":true}\n"
	.section	.rodata.str1.1
.LC19:
	.string	"stdout row suffix"
.LC20:
	.string	"munmap failed"
	.section	.rodata.str1.8
	.align 8
.LC21:
	.string	"composition stage did not return ordinary status0"
	.text
	.p2align 4
	.type	ordinary_call, @function
ordinary_call:
.LFB36:
	.cfi_startproc
	pushq	%r15
	.cfi_def_cfa_offset 16
	.cfi_offset 15, -16
	pushq	%r14
	.cfi_def_cfa_offset 24
	.cfi_offset 14, -24
	pushq	%r13
	.cfi_def_cfa_offset 32
	.cfi_offset 13, -32
	movl	%edx, %r13d
	pushq	%r12
	.cfi_def_cfa_offset 40
	.cfi_offset 12, -40
	pushq	%rbp
	.cfi_def_cfa_offset 48
	.cfi_offset 6, -48
	movq	%r8, %rbp
	pushq	%rbx
	.cfi_def_cfa_offset 56
	.cfi_offset 3, -56
	movq	%r9, %rbx
	subq	$232, %rsp
	.cfi_def_cfa_offset 288
	leaq	128(%rsp), %r12
	movl	%edi, 12(%rsp)
	movl	%esi, 28(%rsp)
	movq	%r12, %rdi
	movl	$109, %esi
	movq	%rcx, 16(%rsp)
	call	make_region
	leaq	176(%rsp), %rax
	movl	$165, %esi
	movq	%rax, %rdi
	call	make_region
	movq	page_bytes(%rip), %r14
	leaq	1(%rbp), %rdx
	cmpq	%rdx, %r14
	jb	.L62
	testl	%r13d, %r13d
	movq	136(%rsp), %rdi
	leaq	1(%rbx), %rdx
	leaq	176(%rsp), %rax
	jne	.L63
	movq	%r12, 64(%rsp)
	movq	%rdi, 72(%rsp)
	movq	$0, 80(%rsp)
	movq	%rbp, 88(%rsp)
	cmpq	%rdx, %r14
	jb	.L62
	xorl	%r12d, %r12d
.L80:
	movq	184(%rsp), %r15
	movq	16(%rsp), %rsi
	movq	%rbp, %rdx
	movq	%rax, 96(%rsp)
	movq	%r12, 112(%rsp)
	addq	%r12, %r15
	movq	%rbx, 120(%rsp)
	movq	%r15, 104(%rsp)
	call	memcpy
	movq	136(%rsp), %rsi
	movq	144(%rsp), %rdi
	movq	%r14, %rdx
	call	memcpy
	movq	152(%rsp), %rsi
	movl	$1, %edx
	movq	136(%rsp), %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L96
	movl	12(%rsp), %edi
	leaq	56(%rsp), %rcx
	leaq	96(%rsp), %rdx
	movl	$1, 160(%rsp)
	leaq	64(%rsp), %rsi
	movq	entries(%rip), %r14
	call	checked_call
	cmpq	$0, 56(%rsp)
	movl	%eax, 24(%rsp)
	jne	.L68
	addq	$1, %r14
	cmpq	entries(%rip), %r14
	jne	.L68
	movq	page_bytes(%rip), %r14
	movq	144(%rsp), %rsi
	movq	136(%rsp), %rdi
	movq	%r14, %rdx
	call	memcmp
	testl	%eax, %eax
	jne	.L97
	movq	192(%rsp), %rsi
	movq	184(%rsp), %rdi
	movq	%r12, %rdx
	movq	%rsi, 40(%rsp)
	movq	%rdi, 32(%rsp)
	call	memcmp
	testl	%eax, %eax
	jne	.L71
	movq	40(%rsp), %rsi
	movq	32(%rsp), %rdi
	movq	%r14, %rdx
	leaq	(%rbx,%r12), %rax
	subq	%rbx, %rdx
	subq	%r12, %rdx
	addq	%rax, %rsi
	addq	%rax, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L71
	cmpq	$0, 288(%rsp)
	je	.L73
	movq	288(%rsp), %rdi
	movq	%rbx, %rdx
	movq	%r15, %rsi
	call	memcpy
.L73:
	movl	12(%rsp), %ecx
	movl	28(%rsp), %edx
	xorl	%eax, %eax
	movl	%r13d, %r8d
	movl	current_record(%rip), %esi
	movl	$.LC14, %edi
	call	printf
	testl	%eax, %eax
	js	.L98
	movq	16(%rsp), %rdi
	movq	%rbp, %rsi
	call	hex_bytes
	xorl	%eax, %eax
	movq	%rbx, %rsi
	movl	$.LC16, %edi
	call	printf
	testl	%eax, %eax
	js	.L99
	movq	%rbx, %rsi
	movq	%r15, %rdi
	call	hex_bytes
	movl	24(%rsp), %esi
	xorl	%eax, %eax
	movl	$.LC18, %edi
	call	printf
	testl	%eax, %eax
	js	.L100
	movq	page_bytes(%rip), %rax
	movq	176(%rsp), %rdi
	addq	$1, rows(%rip)
	leaq	(%rax,%rax,2), %rbx
	movq	%rbx, %rsi
	call	munmap
	testl	%eax, %eax
	jne	.L78
	movq	192(%rsp), %rdi
	call	free
	movq	128(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movq	%rbx, %rsi
	movq	$0, 192(%rsp)
	movaps	%xmm0, 176(%rsp)
	call	munmap
	testl	%eax, %eax
	jne	.L78
	movq	144(%rsp), %rdi
	call	free
	movl	24(%rsp), %eax
	pxor	%xmm0, %xmm0
	movq	$0, 144(%rsp)
	movaps	%xmm0, 128(%rsp)
	testl	%eax, %eax
	je	.L61
	testb	$1, 296(%rsp)
	jne	.L101
.L61:
	addq	$232, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 56
	popq	%rbx
	.cfi_def_cfa_offset 48
	popq	%rbp
	.cfi_def_cfa_offset 40
	popq	%r12
	.cfi_def_cfa_offset 32
	popq	%r13
	.cfi_def_cfa_offset 24
	popq	%r14
	.cfi_def_cfa_offset 16
	popq	%r15
	.cfi_def_cfa_offset 8
	ret
	.p2align 4,,10
	.p2align 3
.L63:
	.cfi_restore_state
	cmpl	$1, %r13d
	je	.L102
	addq	$1, %rdi
	movq	%r12, 64(%rsp)
	movq	%rdi, 72(%rsp)
	movq	$1, 80(%rsp)
	movq	%rbp, 88(%rsp)
	cmpq	%rdx, %r14
	jb	.L62
	movl	$1, %r12d
	jmp	.L80
	.p2align 4,,10
	.p2align 3
.L102:
	movq	%r14, %rcx
	movq	%r12, 64(%rsp)
	subq	%rbp, %rcx
	movq	%rbp, 88(%rsp)
	addq	%rcx, %rdi
	movq	%rcx, 80(%rsp)
	movq	%rdi, 72(%rsp)
	cmpq	%rdx, %r14
	jb	.L62
	movq	%r14, %r12
	subq	%rbx, %r12
	jmp	.L80
.L62:
	movl	$.LC9, %edi
	call	fail
.L71:
	movl	$.LC13, %edi
	call	fail
.L68:
	movl	$.LC11, %edi
	call	fail
.L78:
	movl	$.LC20, %edi
	call	fail
.L96:
	movl	$.LC10, %edi
	call	fail
.L99:
	movl	$.LC17, %edi
	call	fail
.L100:
	movl	$.LC19, %edi
	call	fail
.L98:
	movl	$.LC15, %edi
	call	fail
.L97:
	movl	$.LC12, %edi
	call	fail
.L101:
	movl	$.LC21, %edi
	call	fail
	.cfi_endproc
.LFE36:
	.size	ordinary_call, .-ordinary_call
	.section	.rodata.str1.8
	.align 8
.LC22:
	.string	"one frozen binary fixture pathname required"
	.section	.rodata.str1.1
.LC23:
	.string	"rb"
.LC24:
	.string	"bounded OS page size"
.LC25:
	.string	"original fixture open"
	.section	.rodata.str1.8
	.align 8
.LC26:
	.string	"complete original binary fixture record"
	.section	.rodata.str1.1
.LC27:
	.string	"fixture magic and version"
.LC28:
	.string	"fixed bounded fixture count"
	.section	.rodata.str1.8
	.align 8
.LC29:
	.string	"complete bounded sequential fixture header"
	.section	.rodata.str1.1
.LC30:
	.string	"entire binary fixture cap"
	.section	.rodata.str1.8
	.align 8
.LC31:
	.string	"ordinary fixture has no hidden auxiliary data"
	.align 8
.LC32:
	.string	"one fixed captured compare composition shape"
	.align 8
.LC33:
	.string	"captured global is shared by read and raw sum"
	.align 8
.LC34:
	.string	"planner returned an unknown numeric route"
	.align 8
.LC35:
	.string	"{\"kind\":\"composition\",\"record\":%u,\"route\":%lu,\"result_hex\":\""
	.section	.rodata.str1.1
.LC36:
	.string	"composition row prefix"
.LC37:
	.string	"\",\"raw_sum_hex\":"
.LC38:
	.string	"composition sum field"
.LC39:
	.string	"null"
.LC40:
	.string	"absent precise sum"
.LC41:
	.string	"sum quote"
	.section	.rodata.str1.8
	.align 8
.LC42:
	.string	",\"stages\":%u,\"sum_entries\":%u,\"exact_entries\":%u}\n"
	.section	.rodata.str1.1
.LC43:
	.string	"composition row suffix"
	.section	.rodata.str1.8
	.align 8
.LC44:
	.string	"negative borrow fixture has no hidden auxiliary data"
	.section	.rodata.str1.1
.LC45:
	.string	"fixed negative borrow control"
	.section	.rodata.str1.8
	.align 8
.LC46:
	.string	"invalid borrow must be rejected before target entry"
	.align 8
.LC47:
	.string	"caller-refused attempt changed a complete backing mapping"
	.align 8
.LC48:
	.string	"{\"kind\":\"borrow-refusal\",\"record\":%u,\"operation\":%u,\"placement\":%u,\"control\":%u,\"reason\":\"%s\",\"target_entries\":0,\"input_preserved\":true,\"output_preserved\":true}\n"
	.section	.rodata.str1.1
.LC49:
	.string	"borrow refusal stdout"
	.section	.rodata.str1.8
	.align 8
.LC50:
	.string	"complete progress stdout flush"
	.align 8
.LC51:
	.string	"complete fixture EOF and close"
	.align 8
.LC52:
	.string	"{\"schema\":\"heptakernel.percpu-views-native-stream.v1\",\"status\":\"NATIVE_STREAM_COMPLETE\",\"records\":%u,\"rows_before_summary\":%lu,\"target_entries\":%lu,\"borrow_refusals\":%lu,\"compositions\":%lu,\"slow_compositions\":%lu,\"per_operation_entries\":["
	.section	.rodata.str1.1
.LC53:
	.string	"summary prefix"
.LC54:
	.string	","
.LC55:
	.string	"%s%lu"
.LC56:
	.string	"summary operation count"
	.section	.rodata.str1.8
	.align 8
.LC57:
	.string	"],\"data_model\":\"LP64\",\"byte_order\":\"little\",\"page_bytes\":%zu,\"original_HIA_compiler_calls\":0,\"live_CPU_lock_atomic_kernel_qualified\":false}\n"
	.align 8
.LC58:
	.string	"complete original native summary"
	.section	.rodata.str1.1
.LC59:
	.string	""
	.section	.text.startup,"ax",@progbits
	.p2align 4
	.globl	main
	.type	main, @function
main:
.LFB40:
	.cfi_startproc
	pushq	%r15
	.cfi_def_cfa_offset 16
	.cfi_offset 15, -16
	pushq	%r14
	.cfi_def_cfa_offset 24
	.cfi_offset 14, -24
	pushq	%r13
	.cfi_def_cfa_offset 32
	.cfi_offset 13, -32
	pushq	%r12
	.cfi_def_cfa_offset 40
	.cfi_offset 12, -40
	pushq	%rbp
	.cfi_def_cfa_offset 48
	.cfi_offset 6, -48
	pushq	%rbx
	.cfi_def_cfa_offset 56
	.cfi_offset 3, -56
	subq	$2376, %rsp
	.cfi_def_cfa_offset 2432
	cmpl	$2, %edi
	jne	.L257
	movl	$30, %edi
	movq	%rsi, %rbx
	call	sysconf
	leaq	-4096(%rax), %rdx
	cmpq	$61440, %rdx
	ja	.L105
	leaq	-1(%rax), %rdx
	andq	%rax, %rdx
	movq	%rdx, %r13
	jne	.L105
	movq	8(%rbx), %rdi
	movl	$.LC23, %esi
	movq	%rax, page_bytes(%rip)
	call	fopen
	movq	%rax, 24(%rsp)
	testq	%rax, %rax
	je	.L258
	movq	24(%rsp), %rcx
	movl	$16, %edx
	movl	$1, %esi
	leaq	80(%rsp), %rdi
	call	fread
	movq	%rax, 32(%rsp)
	cmpq	$16, %rax
	jne	.L113
	movl	$8, %edx
	movl	$magic.1, %esi
	leaq	80(%rsp), %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L109
	xorl	%eax, %eax
	xorl	%r10d, %r10d
	leaq	88(%rsp), %rdi
.L110:
	movzbl	(%rdi,%rax), %edx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %edx
	orl	%edx, %r10d
	cmpq	$4, %rax
	jne	.L110
	cmpl	$1, %r10d
	jne	.L109
	xorl	%eax, %eax
	xorl	%esi, %esi
	leaq	92(%rsp), %rdi
.L111:
	movzbl	(%rdi,%rax), %edx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %edx
	orl	%edx, %esi
	cmpq	$4, %rax
	jne	.L111
	leal	-1(%rsi), %eax
	movl	%esi, 52(%rsp)
	cmpl	$19999, %eax
	ja	.L252
	movl	%r10d, 12(%rsp)
	movq	%r13, 56(%rsp)
	.p2align 4
	.p2align 3
.L112:
	movl	12(%rsp), %eax
	movq	24(%rsp), %rcx
	movl	$32, %edx
	movl	$1, %esi
	leaq	96(%rsp), %rdi
	movl	%eax, current_record(%rip)
	call	fread
	cmpq	$32, %rax
	jne	.L113
	xorl	%eax, %eax
	xorl	%edx, %edx
.L114:
	movzbl	96(%rsp,%rax), %esi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %esi
	orl	%esi, %edx
	cmpq	$4, %rax
	jne	.L114
	xorl	%eax, %eax
	xorl	%r13d, %r13d
.L115:
	movzbl	100(%rsp,%rax), %esi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %esi
	orl	%esi, %r13d
	cmpq	$4, %rax
	jne	.L115
	xorl	%eax, %eax
	xorl	%r15d, %r15d
	leaq	104(%rsp), %rdi
.L116:
	movzbl	(%rdi,%rax), %esi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %esi
	orl	%esi, %r15d
	cmpq	$4, %rax
	jne	.L116
	xorl	%eax, %eax
	xorl	%r12d, %r12d
	leaq	108(%rsp), %rdi
.L117:
	movzbl	(%rdi,%rax), %esi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %esi
	orl	%esi, %r12d
	cmpq	$4, %rax
	jne	.L117
	xorl	%eax, %eax
	xorl	%r9d, %r9d
	leaq	112(%rsp), %rdi
.L118:
	movzbl	(%rdi,%rax), %esi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %esi
	orl	%esi, %r9d
	cmpq	$4, %rax
	jne	.L118
	xorl	%eax, %eax
	xorl	%ebp, %ebp
	leaq	116(%rsp), %rdi
.L119:
	movzbl	(%rdi,%rax), %esi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %esi
	orl	%esi, %ebp
	cmpq	$4, %rax
	jne	.L119
	xorl	%eax, %eax
	xorl	%ebx, %ebx
	leaq	120(%rsp), %rdi
.L120:
	movzbl	(%rdi,%rax), %esi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %esi
	orl	%esi, %ebx
	cmpq	$4, %rax
	jne	.L120
	xorl	%eax, %eax
	xorl	%r14d, %r14d
	leaq	124(%rsp), %rdi
.L121:
	movzbl	(%rdi,%rax), %esi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %esi
	orl	%esi, %r14d
	cmpq	$4, %rax
	jne	.L121
	movl	12(%rsp), %eax
	cmpl	%eax, %edx
	jne	.L122
	cmpl	$2, %r13d
	ja	.L122
	cmpl	$7, %r15d
	ja	.L122
	cmpl	$2, %r12d
	ja	.L122
	cmpl	$1032, %r9d
	setbe	%dl
	cmpl	$64, %ebp
	setbe	%al
	testb	%al, %dl
	je	.L122
	cmpl	$1032, %ebx
	ja	.L122
	movq	32(%rsp), %rax
	movl	%r9d, %r8d
	movl	%ebx, %edx
	movq	%rdx, 16(%rsp)
	leaq	32(%r8,%rax), %rax
	addq	%rdx, %rax
	movq	%rax, 32(%rsp)
	cmpq	$8388608, %rax
	ja	.L259
	movq	24(%rsp), %rcx
	movq	%r8, %rdx
	movl	$1, %esi
	leaq	288(%rsp), %rdi
	movq	%r8, 40(%rsp)
	movl	%r9d, 48(%rsp)
	call	fread
	movq	40(%rsp), %r8
	cmpq	%rax, %r8
	jne	.L113
	movq	24(%rsp), %rcx
	movq	16(%rsp), %rdx
	movl	$1, %esi
	leaq	1328(%rsp), %rdi
	call	fread
	cmpq	%rax, 16(%rsp)
	jne	.L113
	testl	%r13d, %r13d
	movq	40(%rsp), %r8
	movl	48(%rsp), %r9d
	jne	.L126
	orl	%r14d, %ebx
	jne	.L260
	pushq	$0
	.cfi_def_cfa_offset 2440
	movl	%r15d, %edi
	movl	%ebp, %r9d
	movl	%r12d, %edx
	pushq	$0
	.cfi_def_cfa_offset 2448
	xorl	%esi, %esi
	leaq	304(%rsp), %rcx
	call	ordinary_call
	popq	%rdi
	.cfi_def_cfa_offset 2440
	popq	%r8
	.cfi_def_cfa_offset 2432
.L128:
	testb	$63, 12(%rsp)
	je	.L261
.L175:
	movl	12(%rsp), %ebx
	leal	1(%rbx), %eax
	cmpl	%ebx, 52(%rsp)
	je	.L262
	movl	%eax, 12(%rsp)
	jmp	.L112
	.p2align 4,,10
	.p2align 3
.L126:
	cmpl	$1, %r13d
	je	.L263
	testl	%ebx, %ebx
	jne	.L264
	leaq	-8(%r8), %rax
	movq	%r8, 16(%rsp)
	cmpq	$1024, %rax
	ja	.L150
	leaq	-8(%rbp), %rax
	cmpq	$56, %rax
	ja	.L150
	leal	-1(%r14), %eax
	cmpl	$6, %eax
	ja	.L150
	leaq	192(%rsp), %r13
	movl	$109, %esi
	movq	%r13, %rdi
	call	make_region
	leaq	240(%rsp), %rcx
	movl	$165, %esi
	movq	%rcx, %rdi
	call	make_region
	movq	16(%rsp), %r8
	movq	page_bytes(%rip), %rbx
	leaq	1(%r8), %rax
	cmpq	%rax, %rbx
	jb	.L151
	testl	%r12d, %r12d
	movq	200(%rsp), %rdi
	leaq	1(%rbp), %rax
	leaq	240(%rsp), %rcx
	je	.L265
	cmpl	$1, %r12d
	je	.L266
	addq	$1, %rdi
	movq	%r13, 128(%rsp)
	movq	%rdi, 136(%rsp)
	movq	$1, 144(%rsp)
	movq	%r8, 152(%rsp)
	cmpq	%rax, %rbx
	jb	.L151
	movl	$1, %r9d
.L184:
	movq	248(%rsp), %rax
	movq	%r8, %rdx
	leaq	288(%rsp), %rsi
	movq	%r9, 176(%rsp)
	movq	%r9, 16(%rsp)
	addq	%r9, %rax
	movq	%rcx, 160(%rsp)
	movq	%rax, 168(%rsp)
	movq	%rbp, 184(%rsp)
	call	memcpy
	movq	200(%rsp), %rsi
	movq	208(%rsp), %rdi
	movq	%rbx, %rdx
	call	memcpy
	movq	216(%rsp), %rsi
	movl	$1, %edx
	movq	200(%rsp), %rdi
	call	mprotect
	movq	16(%rsp), %r9
	testl	%eax, %eax
	jne	.L164
	movl	$1, 224(%rsp)
	cmpl	$6, %r14d
	ja	.L157
	movl	%r14d, %eax
	jmp	*.L159(,%rax,8)
	.section	.rodata
	.align 8
	.align 4
.L159:
	.quad	.L157
	.quad	.L163
	.quad	.L163
	.quad	.L162
	.quad	.L161
	.quad	.L160
	.quad	.L158
	.section	.text.startup
	.p2align 4,,10
	.p2align 3
.L163:
	movq	216(%rsp), %rsi
	movq	200(%rsp), %rdi
	movl	$3, %edx
	call	mprotect
	testl	%eax, %eax
	jne	.L164
	movq	200(%rsp), %rax
	movq	%r13, 160(%rsp)
	movl	$3, 224(%rsp)
	movq	$64, 144(%rsp)
	leaq	64(%rax), %rdx
	movq	%rdx, 136(%rsp)
	xorl	%edx, %edx
	cmpl	$1, %r14d
	setne	%dl
	addq	$64, %rdx
	addq	%rdx, %rax
	movq	%rdx, 176(%rsp)
	movq	%rax, 168(%rsp)
	.p2align 4
	.p2align 3
.L166:
	leaq	72(%rsp), %rcx
	leaq	160(%rsp), %rdx
	movl	%r15d, %edi
	movq	entries(%rip), %rbp
	leaq	128(%rsp), %rsi
	call	checked_call
	cmpl	$-1, %eax
	jne	.L167
	movq	72(%rsp), %rbx
	testq	%rbx, %rbx
	je	.L167
	cmpq	entries(%rip), %rbp
	jne	.L167
	testb	$1, 224(%rsp)
	je	.L267
.L169:
	movq	page_bytes(%rip), %rbp
	movq	208(%rsp), %rsi
	movq	200(%rsp), %rdi
	movq	%rbp, %rdx
	call	memcmp
	testl	%eax, %eax
	jne	.L170
	movq	256(%rsp), %rsi
	movq	248(%rsp), %rdi
	movq	%rbp, %rdx
	call	memcmp
	testl	%eax, %eax
	jne	.L170
	movl	current_record(%rip), %esi
	xorl	%eax, %eax
	movq	%rbx, %r9
	movl	%r14d, %r8d
	movl	%r12d, %ecx
	movl	%r15d, %edx
	movl	$.LC48, %edi
	call	printf
	testl	%eax, %eax
	js	.L268
	movq	page_bytes(%rip), %rax
	movq	240(%rsp), %rdi
	addq	$1, rows(%rip)
	leaq	(%rax,%rax,2), %rbx
	movq	%rbx, %rsi
	call	munmap
	testl	%eax, %eax
	jne	.L174
	movq	256(%rsp), %rdi
	call	free
	movq	192(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movq	%rbx, %rsi
	movq	$0, 256(%rsp)
	movaps	%xmm0, 240(%rsp)
	call	munmap
	testl	%eax, %eax
	jne	.L174
	movq	208(%rsp), %rdi
	call	free
	testb	$63, 12(%rsp)
	jne	.L175
.L261:
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	je	.L175
	movl	$.LC50, %edi
	call	fail
	.p2align 4,,10
	.p2align 3
.L158:
	xorl	%eax, %eax
	testq	%r9, %r9
	sete	%al
	addq	248(%rsp), %rax
	movq	%rax, 168(%rsp)
	jmp	.L166
	.p2align 4,,10
	.p2align 3
.L161:
	movq	216(%rsp), %rsi
	movq	200(%rsp), %rdi
	xorl	%edx, %edx
	call	mprotect
	testl	%eax, %eax
	jne	.L164
	movl	$0, 224(%rsp)
	jmp	.L166
	.p2align 4,,10
	.p2align 3
.L162:
	movq	264(%rsp), %rsi
	movq	248(%rsp), %rdi
	movl	$1, %edx
	call	mprotect
	testl	%eax, %eax
	jne	.L164
	movl	$1, 272(%rsp)
	jmp	.L166
	.p2align 4,,10
	.p2align 3
.L160:
	movq	$-1, 152(%rsp)
	jmp	.L166
	.p2align 4,,10
	.p2align 3
.L263:
	cmpl	$4, %r15d
	jne	.L130
	cmpl	$32, %r9d
	jne	.L130
	cmpl	$8, %ebp
	jne	.L130
	testl	%r14d, %r14d
	jne	.L130
	cmpq	$7, 16(%rsp)
	jbe	.L133
	andl	$7, %ebx
	jne	.L133
	movl	$8, %edx
	leaq	1328(%rsp), %rsi
	leaq	288(%rsp), %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L133
	pushq	$1
	.cfi_def_cfa_offset 2440
	movl	$8, %r9d
	movl	$8, %r8d
	xorl	%esi, %esi
	movl	%r12d, %edx
	xorl	%edi, %edi
	leaq	72(%rsp), %rbp
	pushq	%rbp
	.cfi_def_cfa_offset 2448
	leaq	304(%rsp), %rcx
	leaq	256(%rsp), %r13
	call	ordinary_call
	movq	%rbp, %rsi
	movq	%r13, %rdi
	movl	$8, %edx
	call	memcpy
	leaq	312(%rsp), %rbp
	movl	$24, %edx
	leaq	264(%rsp), %rdi
	movq	%rbp, %rsi
	call	memcpy
	pushq	$1
	.cfi_def_cfa_offset 2456
	movq	%r13, %rcx
	movl	%r12d, %edx
	movl	$16, %r9d
	movl	$32, %r8d
	movl	$1, %esi
	xorl	%r13d, %r13d
	movl	$4, %edi
	leaq	184(%rsp), %r14
	pushq	%r14
	.cfi_def_cfa_offset 2464
	call	ordinary_call
	addq	$32, %rsp
	.cfi_def_cfa_offset 2432
	xorl	%edx, %edx
	.p2align 5
	.p2align 4
	.p2align 3
.L134:
	movzbl	(%r14,%rdx), %eax
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rax
	orq	%rax, %r13
	cmpq	$8, %rdx
	jne	.L134
	cmpq	$1, %r13
	ja	.L269
	addq	$1, compositions(%rip)
	testq	%r13, %r13
	jne	.L136
	leaq	128(%rsp), %rbp
	leaq	168(%rsp), %rsi
	movl	$8, %edx
	movq	%rbp, %rdi
	call	memcpy
.L137:
	movl	current_record(%rip), %esi
	xorl	%eax, %eax
	movq	%r13, %rdx
	movl	$.LC35, %edi
	call	printf
	testl	%eax, %eax
	js	.L270
	leaq	136(%rsp), %r12
	.p2align 4
	.p2align 3
.L141:
	movzbl	0(%rbp), %eax
	movq	stdout(%rip), %rsi
	shrb	$4, %al
	andl	$15, %eax
	movsbl	digits.0(%rax), %edi
	call	putc
	cmpl	$-1, %eax
	je	.L140
	movzbl	0(%rbp), %eax
	movq	stdout(%rip), %rsi
	andl	$15, %eax
	movsbl	digits.0(%rax), %edi
	call	putc
	cmpl	$-1, %eax
	je	.L140
	addq	$1, %rbp
	cmpq	%rbp, %r12
	jne	.L141
	xorl	%eax, %eax
	movl	$.LC37, %edi
	call	printf
	testl	%eax, %eax
	js	.L271
	testq	%r13, %r13
	jne	.L143
	xorl	%eax, %eax
	movl	$.LC39, %edi
	call	printf
	testl	%eax, %eax
	js	.L272
	movl	$2, %esi
.L144:
	xorl	%eax, %eax
	movl	%ebx, %ecx
	movl	%ebx, %edx
	movl	$.LC42, %edi
	call	printf
	testl	%eax, %eax
	js	.L273
	addq	$1, rows(%rip)
	jmp	.L128
	.p2align 4,,10
	.p2align 3
.L265:
	movq	%r13, 128(%rsp)
	movq	%rdi, 136(%rsp)
	movq	$0, 144(%rsp)
	movq	%r8, 152(%rsp)
	cmpq	%rax, %rbx
	jb	.L151
	xorl	%r9d, %r9d
	jmp	.L184
	.p2align 4,,10
	.p2align 3
.L267:
	movq	216(%rsp), %rsi
	movq	200(%rsp), %rdi
	movl	$1, %edx
	call	mprotect
	testl	%eax, %eax
	jne	.L164
	movl	$1, 224(%rsp)
	jmp	.L169
	.p2align 4,,10
	.p2align 3
.L136:
	pushq	$1
	.cfi_def_cfa_offset 2440
	movl	$8, %r9d
	movl	%r12d, %edx
	movl	$2, %esi
	movl	$2, %edi
	addq	$1, slow_compositions(%rip)
	leaq	80(%rsp), %r15
	pushq	%r15
	.cfi_def_cfa_offset 2448
	movq	32(%rsp), %r8
	leaq	1344(%rsp), %rcx
	leaq	208(%rsp), %r14
	call	ordinary_call
	movl	$8, %edx
	movq	%r15, %rsi
	movq	%r14, %rdi
	call	memcpy
	leaq	216(%rsp), %rdi
	movq	%rbp, %rsi
	movl	$8, %edx
	call	memcpy
	pushq	$1
	.cfi_def_cfa_offset 2456
	movl	$8, %r9d
	movq	%r14, %rcx
	movl	$16, %r8d
	movl	%r12d, %edx
	movl	$3, %esi
	movl	$5, %edi
	leaq	152(%rsp), %rbp
	pushq	%rbp
	.cfi_def_cfa_offset 2464
	call	ordinary_call
	addq	$32, %rsp
	.cfi_def_cfa_offset 2432
	jmp	.L137
	.p2align 4,,10
	.p2align 3
.L143:
	movq	stdout(%rip), %rsi
	movl	$34, %edi
	call	putc
	cmpl	$-1, %eax
	je	.L147
	leaq	72(%rsp), %rbx
	.p2align 4
	.p2align 3
.L146:
	movzbl	(%rbx), %eax
	movq	stdout(%rip), %rsi
	shrb	$4, %al
	andl	$15, %eax
	movsbl	digits.0(%rax), %edi
	call	putc
	cmpl	$-1, %eax
	je	.L140
	movzbl	(%rbx), %eax
	movq	stdout(%rip), %rsi
	andl	$15, %eax
	movsbl	digits.0(%rax), %edi
	call	putc
	cmpl	$-1, %eax
	je	.L140
	addq	$1, %rbx
	leaq	80(%rsp), %rax
	cmpq	%rbx, %rax
	jne	.L146
	movq	stdout(%rip), %rsi
	movl	$34, %edi
	call	putc
	cmpl	$-1, %eax
	je	.L147
	movl	$1, %ebx
	movl	$4, %esi
	jmp	.L144
	.p2align 4,,10
	.p2align 3
.L266:
	movq	%rbx, %rdx
	movq	%r13, 128(%rsp)
	subq	%r8, %rdx
	movq	%r8, 152(%rsp)
	addq	%rdx, %rdi
	movq	%rdx, 144(%rsp)
	movq	%rdi, 136(%rsp)
	cmpq	%rax, %rbx
	jb	.L151
	movq	%rbx, %r9
	subq	%rbp, %r9
	jmp	.L184
.L157:
	leaq	1(%rbx), %rax
	movq	%rax, 184(%rsp)
	jmp	.L166
.L262:
	movq	24(%rsp), %rdi
	movq	56(%rsp), %r13
	call	fgetc
	addl	$1, %eax
	jne	.L177
	movq	24(%rsp), %rbx
	movq	%rbx, %rdi
	call	ferror
	testl	%eax, %eax
	jne	.L177
	movq	%rbx, %rdi
	call	fclose
	testl	%eax, %eax
	jne	.L177
	pushq	%rdx
	.cfi_def_cfa_offset 2440
	movq	entries(%rip), %rcx
	movl	$.LC52, %edi
	pushq	slow_compositions(%rip)
	.cfi_def_cfa_offset 2448
	movq	compositions(%rip), %r9
	movl	68(%rsp), %esi
	movq	refusals(%rip), %r8
	movq	rows(%rip), %rdx
	call	printf
	popq	%rcx
	.cfi_def_cfa_offset 2440
	popq	%rsi
	.cfi_def_cfa_offset 2432
	testl	%eax, %eax
	js	.L274
	.p2align 4
	.p2align 3
.L178:
	movq	per_operation(,%r13,8), %rdx
	testq	%r13, %r13
	je	.L179
	xorl	%eax, %eax
	movl	$.LC54, %esi
	movl	$.LC55, %edi
	call	printf
	testl	%eax, %eax
	js	.L186
	addq	$1, %r13
	cmpq	$8, %r13
	jne	.L178
	movq	page_bytes(%rip), %rsi
	xorl	%eax, %eax
	movl	$.LC57, %edi
	call	printf
	testl	%eax, %eax
	js	.L183
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	jne	.L183
	addq	$2376, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 56
	xorl	%eax, %eax
	popq	%rbx
	.cfi_def_cfa_offset 48
	popq	%rbp
	.cfi_def_cfa_offset 40
	popq	%r12
	.cfi_def_cfa_offset 32
	popq	%r13
	.cfi_def_cfa_offset 24
	popq	%r14
	.cfi_def_cfa_offset 16
	popq	%r15
	.cfi_def_cfa_offset 8
	ret
	.p2align 4,,10
	.p2align 3
.L179:
	.cfi_restore_state
	xorl	%eax, %eax
	movl	$.LC59, %esi
	movl	$.LC55, %edi
	call	printf
	testl	%eax, %eax
	js	.L186
	movl	$1, %r13d
	jmp	.L178
.L140:
	movl	$.LC1, %edi
	call	fail
.L122:
	movl	$.LC29, %edi
	call	fail
.L113:
	movl	$.LC26, %edi
	call	fail
.L151:
	movl	$.LC9, %edi
	call	fail
.L167:
	movl	$.LC46, %edi
	call	fail
.L150:
	movl	$.LC45, %edi
	call	fail
.L259:
	movl	$.LC30, %edi
	call	fail
.L133:
	movl	$.LC33, %edi
	call	fail
.L174:
	movl	$.LC20, %edi
	call	fail
.L170:
	movl	$.LC47, %edi
	call	fail
.L164:
	movl	$.LC10, %edi
	call	fail
.L257:
	movl	$.LC22, %edi
	call	fail
.L270:
	movl	$.LC36, %edi
	call	fail
.L269:
	movl	$.LC34, %edi
	call	fail
.L252:
	movl	$.LC28, %edi
	call	fail
.L105:
	movl	$.LC24, %edi
	call	fail
.L273:
	movl	$.LC43, %edi
	call	fail
.L177:
	movl	$.LC51, %edi
	call	fail
.L147:
	movl	$.LC41, %edi
	call	fail
.L272:
	movl	$.LC40, %edi
	call	fail
.L271:
	movl	$.LC38, %edi
	call	fail
.L274:
	movl	$.LC53, %edi
	call	fail
.L109:
	movl	$.LC27, %edi
	call	fail
.L183:
	movl	$.LC58, %edi
	call	fail
.L186:
	movl	$.LC56, %edi
	call	fail
.L264:
	movl	$.LC44, %edi
	call	fail
.L260:
	movl	$.LC31, %edi
	call	fail
.L268:
	movl	$.LC49, %edi
	call	fail
.L258:
	movl	$.LC25, %edi
	call	fail
.L130:
	movl	$.LC32, %edi
	call	fail
	.cfi_endproc
.LFE40:
	.size	main, .-main
	.section	.rodata
	.align 16
	.type	digits.0, @object
	.size	digits.0, 17
digits.0:
	.string	"0123456789abcdef"
	.align 8
	.type	magic.1, @object
	.size	magic.1, 8
magic.1:
	.string	"PCNV001"
	.local	current_record
	.comm	current_record,4,4
	.local	rows
	.comm	rows,8,8
	.local	slow_compositions
	.comm	slow_compositions,8,8
	.local	compositions
	.comm	compositions,8,8
	.local	refusals
	.comm	refusals,8,8
	.local	per_operation
	.comm	per_operation,64,32
	.local	entries
	.comm	entries,8,8
	.local	page_bytes
	.comm	page_bytes,8,8
	.align 32
	.type	functions, @object
	.size	functions, 64
functions:
	.quad	native_linux_percpu_counter_read_snapshot
	.quad	native_linux_percpu_counter_read_positive_smp_snapshot
	.quad	native_linux_percpu_counter_sum_smp_snapshot
	.quad	native_linux_percpu_counter_sum_positive_smp_snapshot
	.quad	native_linux_percpu_counter_compare_plan_snapshot
	.quad	native_linux_percpu_counter_compare_exact_snapshot
	.quad	native_linux_percpu_counter_add_batch_plan_snapshot
	.quad	native_linux_percpu_counter_add_batch_retry_snapshot
	.ident	"GCC: (Debian 14.2.0-19) 14.2.0"
	.section	.note.GNU-stack,"",@progbits
