	.file	"guarded.c"
	.text
	.section	.rodata.str1.1,"aMS",@progbits,1
.LC0:
	.string	"PBFI_FAILURE %s errno=%d\n"
	.text
	.p2align 4
	.type	pbfi_need.part.0, @function
pbfi_need.part.0:
.LFB34:
	.cfi_startproc
	pushq	%rbx
	.cfi_def_cfa_offset 16
	.cfi_offset 3, -16
	movq	%rdi, %rbx
	call	__errno_location
	movq	stderr(%rip), %rdi
	movq	%rbx, %rdx
	movl	$.LC0, %esi
	movl	(%rax), %ecx
	xorl	%eax, %eax
	call	fprintf
	movl	$1, %edi
	call	exit
	.cfi_endproc
.LFE34:
	.size	pbfi_need.part.0, .-pbfi_need.part.0
	.section	.rodata.str1.1
.LC1:
	.string	"mmap"
.LC2:
	.string	"writable initialization"
.LC3:
	.string	"snapshot allocation"
.LC4:
	.string	"read-only native buffers"
	.text
	.p2align 4
	.type	pbfi_make.constprop.0, @function
pbfi_make.constprop.0:
.LFB38:
	.cfi_startproc
	pushq	%r15
	.cfi_def_cfa_offset 16
	.cfi_offset 15, -16
	movl	%ecx, %r15d
	pushq	%r14
	.cfi_def_cfa_offset 24
	.cfi_offset 14, -24
	pushq	%r13
	.cfi_def_cfa_offset 32
	.cfi_offset 13, -32
	movq	%rdx, %r13
	pushq	%r12
	.cfi_def_cfa_offset 40
	.cfi_offset 12, -40
	pushq	%rbp
	.cfi_def_cfa_offset 48
	.cfi_offset 6, -48
	leaq	1(%rdx), %rbp
	pushq	%rbx
	.cfi_def_cfa_offset 56
	.cfi_offset 3, -56
	movq	%rdi, %rbx
	subq	$40, %rsp
	.cfi_def_cfa_offset 96
	movq	%rsi, 24(%rsp)
	movl	%r8d, 16(%rsp)
	cmpl	$2, %ecx
	je	.L6
	movq	$12288, 8(%rsp)
	movl	$4096, %ebp
	testq	%rdx, %rdx
	jne	.L23
.L7:
	movq	8(%rsp), %rsi
	xorl	%r9d, %r9d
	movl	$-1, %r8d
	xorl	%edx, %edx
	movl	$34, %ecx
	xorl	%edi, %edi
	call	mmap
	movq	%rax, %r14
	cmpq	$-1, %rax
	je	.L24
	leaq	4096(%rax), %r12
	movl	$3, %edx
	movq	%rbp, %rsi
	movq	%r12, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L25
	movzbl	16(%rsp), %esi
	movq	%rbp, %rdx
	movq	%r12, %rdi
	call	memset
	movq	%r12, 16(%rsp)
	testl	%r15d, %r15d
	jne	.L26
	testq	%r13, %r13
	jne	.L27
.L12:
	movq	%rbp, %rdi
	call	malloc
	movq	%rax, %r15
	testq	%rax, %rax
	je	.L28
	movq	%rbp, %rdx
	movq	%r12, %rsi
	movq	%rax, %rdi
	call	memcpy
	movl	$1, %edx
	movq	%rbp, %rsi
	movq	%r12, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L29
	movq	16(%rsp), %rax
	movq	%r14, (%rbx)
	movq	%r12, 8(%rbx)
	movq	%rax, 16(%rbx)
	movq	8(%rsp), %rax
	movq	%r15, 24(%rbx)
	movq	%rax, 32(%rbx)
	movq	%rbx, %rax
	movq	%rbp, 40(%rbx)
	movq	%r13, 48(%rbx)
	addq	$40, %rsp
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
.L23:
	.cfi_restore_state
	movq	%rdx, %rbp
.L6:
	addq	$4095, %rbp
	andq	$-4096, %rbp
	leaq	8192(%rbp), %rax
	movq	%rax, 8(%rsp)
	jmp	.L7
	.p2align 4,,10
	.p2align 3
.L26:
	movq	%rbp, %rax
	leaq	4097(%r14), %rdx
	subq	%r13, %rax
	addq	%r12, %rax
	cmpl	$1, %r15d
	cmovne	%rdx, %rax
	movq	%rax, 16(%rsp)
	testq	%r13, %r13
	je	.L12
.L27:
	movq	24(%rsp), %rsi
	movq	16(%rsp), %rdi
	movq	%r13, %rdx
	call	memcpy
	jmp	.L12
.L24:
	movl	$.LC1, %edi
	call	pbfi_need.part.0
.L28:
	movl	$.LC3, %edi
	call	pbfi_need.part.0
.L29:
	movl	$.LC4, %edi
	call	pbfi_need.part.0
.L25:
	movl	$.LC2, %edi
	call	pbfi_need.part.0
	.cfi_endproc
.LFE38:
	.size	pbfi_make.constprop.0, .-pbfi_make.constprop.0
	.section	.rodata.str1.1
.LC5:
	.string	"one fixed fixture argument"
.LC6:
	.string	"4096-byte native guard page"
.LC7:
	.string	"rb"
.LC8:
	.string	"fixture open"
.LC9:
	.string	"fixture allocation"
.LC10:
	.string	"bounded complete fixture"
.LC11:
	.string	"fixture close"
.LC12:
	.string	"PMMFBT01"
.LC13:
	.string	"fixed fixture header"
.LC14:
	.string	"complete record header"
.LC15:
	.string	"exact bounded record"
.LC16:
	.string	"complete record payload"
.LC17:
	.string	"independent linear oracle"
	.section	.rodata.str1.8,"aMS",@progbits,1
	.align 8
.LC18:
	.string	"whole input and canary unchanged"
	.section	.rodata.str1.1
.LC19:
	.string	"PBFI,%u,%u,%u,%u,%u\n"
.LC20:
	.string	"flush complete result"
.LC21:
	.string	"original and candidate result"
.LC22:
	.string	"unmap"
	.section	.rodata.str1.8
	.align 8
.LC23:
	.string	"complete fixture and exact native entries"
	.section	.rodata.str1.1
.LC24:
	.string	"DONE,%u,%u,%lu,%lu,%lu\n"
.LC25:
	.string	"flush final count"
	.text
	.p2align 4
	.globl	pbfi_saved_608_main
	.type	pbfi_saved_608_main, @function
pbfi_saved_608_main:
.LFB30:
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
	subq	$360, %rsp
	.cfi_def_cfa_offset 416
	cmpl	$2, %edi
	jne	.L165
	movl	$30, %edi
	movq	%rsi, %rbx
	call	sysconf
	cmpq	$4096, %rax
	jne	.L166
	movq	8(%rbx), %rdi
	movl	$.LC7, %esi
	call	fopen
	movq	%rax, %rbx
	testq	%rax, %rax
	je	.L167
	movl	$2097153, %edi
	call	malloc
	movq	%rax, 144(%rsp)
	testq	%rax, %rax
	je	.L168
	movq	144(%rsp), %rdi
	movq	%rbx, %rcx
	movl	$2097153, %edx
	movl	$1, %esi
	call	fread
	movq	%rbx, %rdi
	movq	%rax, 128(%rsp)
	movq	%rax, %r15
	call	ferror
	testl	%eax, %eax
	jne	.L35
	cmpq	$2097152, %r15
	ja	.L35
	movq	%rbx, %rdi
	call	feof
	testl	%eax, %eax
	je	.L35
	movq	%rbx, %rdi
	call	fclose
	testl	%eax, %eax
	jne	.L169
	cmpq	$15, 128(%rsp)
	jbe	.L38
	movq	144(%rsp), %rbx
	movl	$8, %edx
	movl	$.LC12, %esi
	movq	%rbx, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L38
	movzbl	10(%rbx), %eax
	movzbl	9(%rbx), %edx
	sall	$16, %eax
	sall	$8, %edx
	orl	%edx, %eax
	movzbl	8(%rbx), %edx
	orl	%edx, %eax
	movzbl	11(%rbx), %edx
	sall	$24, %edx
	orl	%edx, %eax
	cmpl	$608, %eax
	jne	.L38
	movzbl	13(%rbx), %eax
	movzbl	14(%rbx), %edx
	sall	$8, %eax
	sall	$16, %edx
	orl	%edx, %eax
	movzbl	12(%rbx), %edx
	orl	%edx, %eax
	movzbl	15(%rbx), %edx
	sall	$24, %edx
	orl	%eax, %edx
	jne	.L38
	movl	$0, 60(%rsp)
	movl	$16, %r11d
	movq	$0, 136(%rsp)
	.p2align 4
	.p2align 3
.L39:
	movq	128(%rsp), %rax
	subq	%r11, %rax
	cmpq	$23, %rax
	jbe	.L40
	movq	144(%rsp), %rax
	xorl	%r8d, %r8d
	xorl	%edx, %edx
	addq	%r11, %rax
.L41:
	movzbl	(%rax,%rdx), %esi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	sall	%cl, %esi
	orl	%esi, %r8d
	cmpq	$4, %rdx
	jne	.L41
	xorl	%edx, %edx
	xorl	%esi, %esi
.L42:
	movzbl	4(%rax,%rsi), %edi
	leal	0(,%rsi,8), %ecx
	addq	$1, %rsi
	sall	%cl, %edi
	orl	%edi, %edx
	cmpq	$4, %rsi
	jne	.L42
	xorl	%esi, %esi
	xorl	%edi, %edi
.L43:
	movzbl	8(%rax,%rdi), %r9d
	leal	0(,%rdi,8), %ecx
	addq	$1, %rdi
	sall	%cl, %r9d
	orl	%r9d, %esi
	cmpq	$4, %rdi
	jne	.L43
	xorl	%r9d, %r9d
	xorl	%edi, %edi
.L44:
	movzbl	12(%rax,%rdi), %r10d
	leal	0(,%rdi,8), %ecx
	addq	$1, %rdi
	sall	%cl, %r10d
	orl	%r10d, %r9d
	cmpq	$4, %rdi
	jne	.L44
	xorl	%r10d, %r10d
	xorl	%edi, %edi
.L45:
	movzbl	16(%rax,%rdi), %ebx
	leal	0(,%rdi,8), %ecx
	addq	$1, %rdi
	sall	%cl, %ebx
	orl	%ebx, %r10d
	cmpq	$4, %rdi
	jne	.L45
	xorl	%ebp, %ebp
	xorl	%edi, %edi
.L46:
	movzbl	20(%rax,%rdi), %ebx
	leal	0(,%rdi,8), %ecx
	addq	$1, %rdi
	sall	%cl, %ebx
	orl	%ebx, %ebp
	cmpq	$4, %rdi
	jne	.L46
	movl	60(%rsp), %ecx
	leaq	24(%r11), %rax
	cmpl	%ecx, %r8d
	jne	.L47
	cmpl	$25, %edx
	ja	.L47
	cmpl	$8264, %esi
	ja	.L47
	cmpl	$1, %r9d
	ja	.L47
	cmpl	$5, %r10d
	ja	.L47
	testl	%ebp, %ebp
	jne	.L47
	movq	128(%rsp), %rbx
	leaq	(%rdx,%rsi), %rcx
	addq	%r9, %rcx
	cmpq	%rax, %rbx
	jb	.L50
	movq	%rbx, %rdi
	subq	%rax, %rdi
	cmpq	%rcx, %rdi
	jb	.L50
	movq	144(%rsp), %rbx
	leaq	(%rax,%rcx), %r11
	leaq	(%rbx,%rax), %r8
	leaq	(%r8,%rdx), %rdi
	leaq	(%rdi,%rsi), %rbx
	movq	%rbx, 104(%rsp)
	cmpq	$24, %rdx
	jne	.L86
	cmpq	$63, %rsi
	jbe	.L86
	xorl	%eax, %eax
	xorl	%r13d, %r13d
	.p2align 5
	.p2align 4
	.p2align 3
.L53:
	movzbl	(%r8,%rax), %ebx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	salq	%cl, %rbx
	orq	%rbx, %r13
	cmpq	$8, %rax
	jne	.L53
	xorl	%eax, %eax
	xorl	%ebp, %ebp
	.p2align 5
	.p2align 4
	.p2align 3
.L54:
	movzbl	8(%r8,%rax), %ebx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	salq	%cl, %rbx
	orq	%rbx, %rbp
	cmpq	$8, %rax
	jne	.L54
	xorl	%eax, %eax
	xorl	%r12d, %r12d
	.p2align 5
	.p2align 4
	.p2align 3
.L55:
	movzbl	16(%r8,%rax), %ebx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	salq	%cl, %rbx
	orq	%rbx, %r12
	cmpq	$8, %rax
	jne	.L55
	xorl	%eax, %eax
	xorl	%r14d, %r14d
	.p2align 5
	.p2align 4
	.p2align 3
.L56:
	movzbl	32(%rdi,%rax), %ebx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	salq	%cl, %rbx
	orq	%rbx, %r14
	cmpq	$8, %rax
	jne	.L56
	xorl	%eax, %eax
	xorl	%r15d, %r15d
	.p2align 5
	.p2align 4
	.p2align 3
.L57:
	movzbl	(%rdi,%rax), %ebx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	salq	%cl, %rbx
	orq	%rbx, %r15
	cmpq	$8, %rax
	jne	.L57
	movabsq	$3552580688320940353, %rcx
	movl	$2, %eax
	cmpq	%rcx, %r15
	jne	.L52
	xorl	%eax, %eax
	xorl	%r15d, %r15d
	.p2align 5
	.p2align 4
	.p2align 3
.L58:
	movzbl	8(%rdi,%rax), %ebx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	salq	%cl, %rbx
	orq	%rbx, %r15
	cmpq	$8, %rax
	jne	.L58
	movl	$2, %eax
	cmpq	%r15, %rbp
	jne	.L52
	xorl	%eax, %eax
	xorl	%r15d, %r15d
	.p2align 5
	.p2align 4
	.p2align 3
.L59:
	movzbl	16(%rdi,%rax), %ebx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	salq	%cl, %rbx
	orq	%rbx, %r15
	cmpq	$8, %rax
	jne	.L59
	movl	$2, %eax
	cmpq	%r15, %r13
	jne	.L52
	xorl	%eax, %eax
	xorl	%r15d, %r15d
	.p2align 5
	.p2align 4
	.p2align 3
.L60:
	movzbl	24(%rdi,%rax), %ebx
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	salq	%cl, %rbx
	orq	%rbx, %r15
	cmpq	$8, %rax
	jne	.L60
	movl	$2, %eax
	cmpq	%r15, %r12
	jne	.L52
	leaq	-1(%rbp), %rax
	cmpq	$65535, %rax
	ja	.L92
	cmpq	%r12, %rbp
	jb	.L92
	testl	$4095, %r13d
	jne	.L92
	movabsq	$4503599627370495, %rax
	cmpq	%r13, %rax
	jb	.L92
	movq	%rbp, %rcx
	movl	$3, %eax
	movabsq	$4503599627370496, %rbx
	salq	$12, %rcx
	subq	%r13, %rbx
	cmpq	%rcx, %rbx
	jb	.L52
	movq	%rbp, %rcx
	subq	%r12, %rcx
	cmpq	%r14, %rcx
	jb	.L52
	leaq	7(%rbp), %rbx
	movq	%rbx, %rcx
	shrq	$3, %rcx
	addq	$64, %rcx
	cmpq	%rcx, %rsi
	jb	.L52
	leaq	40(%rdi), %rax
	leaq	64(%rdi), %rcx
	jmp	.L61
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L171:
	addq	$1, %rax
	cmpq	%rcx, %rax
	je	.L170
.L61:
	cmpb	$0, (%rax)
	je	.L171
.L161:
	movl	$4, %eax
	.p2align 4
	.p2align 3
.L52:
	cmpl	%eax, %r10d
	jne	.L172
	movq	%rdx, 64(%rsp)
	xorl	%r13d, %r13d
	movl	%r10d, %r15d
	movq	%rsi, 72(%rsp)
	movl	%r13d, %r14d
	movq	%r9, 80(%rsp)
	movq	%r8, 112(%rsp)
	movq	%rdi, 120(%rsp)
	movq	%r11, 152(%rsp)
.L65:
	movq	64(%rsp), %r12
	movq	112(%rsp), %rsi
	movl	%r14d, %ecx
	movl	$195, %r8d
	leaq	160(%rsp), %rdi
	movq	%r12, %rdx
	call	pbfi_make.constprop.0
	movq	72(%rsp), %rbp
	movq	120(%rsp), %rsi
	movl	%r14d, %ecx
	movl	$165, %r8d
	leaq	224(%rsp), %rdi
	movq	%rbp, %rdx
	call	pbfi_make.constprop.0
	movq	80(%rsp), %rbx
	movq	104(%rsp), %rsi
	movl	%r14d, %ecx
	movl	$183, %r8d
	leaq	288(%rsp), %rdi
	movq	%rbx, %rdx
	call	pbfi_make.constprop.0
	movq	%rbp, %rcx
	movq	%r12, %rsi
	movq	%rbx, %r9
	movq	240(%rsp), %rax
	movq	176(%rsp), %r13
	movq	304(%rsp), %r8
	addq	$1, 136(%rsp)
	movq	%rax, %rdx
	movq	%r13, %rdi
	movq	%rax, 96(%rsp)
	movq	%r8, 88(%rsp)
	call	pmm_integrity_baseline
	movq	184(%rsp), %rbp
	movq	200(%rsp), %rdx
	movl	%eax, (%rsp)
	movq	168(%rsp), %rax
	movq	%rbp, %rdi
	movq	%rdx, 40(%rsp)
	movq	%rax, %rsi
	movq	%rax, 48(%rsp)
	call	memcmp
	testl	%eax, %eax
	jne	.L164
	movq	232(%rsp), %rax
	movq	248(%rsp), %r12
	movq	264(%rsp), %rdx
	movq	%rax, %rsi
	movq	%r12, %rdi
	movq	%rax, 32(%rsp)
	movq	%rdx, 24(%rsp)
	call	memcmp
	testl	%eax, %eax
	jne	.L164
	movq	296(%rsp), %rax
	movq	312(%rsp), %rbx
	movq	328(%rsp), %rdx
	movq	%rax, %rsi
	movq	%rbx, %rdi
	movq	%rax, 16(%rsp)
	movq	%rdx, 8(%rsp)
	call	memcmp
	testl	%eax, %eax
	jne	.L164
	movq	96(%rsp), %rdx
	movq	64(%rsp), %rsi
	movq	%r13, %rdi
	movq	80(%rsp), %r9
	movq	88(%rsp), %r8
	movq	72(%rsp), %rcx
	call	f0
	movq	40(%rsp), %rdx
	movq	48(%rsp), %rsi
	movq	%rbp, %rdi
	movl	%eax, %r13d
	call	memcmp
	testl	%eax, %eax
	jne	.L164
	movq	24(%rsp), %rdx
	movq	32(%rsp), %rsi
	movq	%r12, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L164
	movq	8(%rsp), %rdx
	movq	16(%rsp), %rsi
	movq	%rbx, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L164
	movl	(%rsp), %r8d
	movl	60(%rsp), %esi
	movl	$.LC19, %edi
	xorl	%eax, %eax
	movl	%r13d, %r9d
	movl	%r15d, %ecx
	movl	%r14d, %edx
	call	printf
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	jne	.L173
	cmpl	%r15d, (%rsp)
	jne	.L103
	cmpl	%r15d, %r13d
	jne	.L103
	movq	8(%rsp), %rdx
	movq	16(%rsp), %rsi
	movq	%rbx, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L164
	movq	320(%rsp), %rsi
	movq	288(%rsp), %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L163
	movq	%rbx, %rdi
	call	free
	movq	24(%rsp), %rdx
	movq	32(%rsp), %rsi
	movq	%r12, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L164
	movq	256(%rsp), %rsi
	movq	224(%rsp), %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L163
	movq	%r12, %rdi
	call	free
	movq	40(%rsp), %rdx
	movq	48(%rsp), %rsi
	movq	%rbp, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L164
	movq	192(%rsp), %rsi
	movq	160(%rsp), %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L163
	movq	%rbp, %rdi
	addl	$1, %r14d
	call	free
	cmpl	$3, %r14d
	jne	.L65
	addl	$1, 60(%rsp)
	movl	60(%rsp), %eax
	movq	152(%rsp), %r11
	cmpl	$608, %eax
	je	.L174
	cmpq	%r11, 128(%rsp)
	jnb	.L39
.L40:
	call	__errno_location
	movl	$.LC14, %edx
	movl	(%rax), %ecx
	jmp	.L162
	.p2align 4,,10
	.p2align 3
.L86:
	movl	$1, %eax
	jmp	.L52
	.p2align 4,,10
	.p2align 3
.L92:
	movl	$3, %eax
	jmp	.L52
.L164:
	call	__errno_location
	movl	$.LC18, %edx
	movl	(%rax), %ecx
.L162:
	movq	stderr(%rip), %rdi
	movl	$.LC0, %esi
	xorl	%eax, %eax
	call	fprintf
	movl	$1, %edi
	call	exit
.L174:
	cmpq	%r11, 128(%rsp)
	jne	.L104
	cmpq	$1824, 136(%rsp)
	jne	.L104
	movl	$.LC24, %edi
	xorl	%eax, %eax
	movl	$1824, %ecx
	movl	$3648, %r9d
	movl	$1824, %r8d
	movl	$3, %edx
	movl	$608, %esi
	call	printf
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	jne	.L175
	movq	144(%rsp), %rdi
	call	free
	addq	$360, %rsp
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
.L170:
	.cfi_restore_state
	movq	%rdx, (%rsp)
	andq	$-8, %rbx
	xorl	%r15d, %r15d
	xorl	%eax, %eax
	.p2align 4
	.p2align 3
.L64:
	movq	%rax, %rdx
	movl	%eax, %ecx
	shrq	$3, %rdx
	andl	$7, %ecx
	movzbl	64(%rdi,%rdx), %edx
	sarl	%cl, %edx
	movl	%edx, %ecx
	andl	$1, %ecx
	cmpq	%r12, %rax
	jnb	.L101
	testl	%ecx, %ecx
	je	.L98
.L101:
	cmpq	%rbp, %rax
	jb	.L102
	andl	$1, %edx
	jne	.L98
.L102:
	cmpq	%r12, %rax
	setnb	%r13b
	cmpq	%rbp, %rax
	setb	%dl
	xorl	$1, %ecx
	addq	$1, %rax
	andl	%r13d, %edx
	andl	%ecx, %edx
	movzbl	%dl, %edx
	addq	%rdx, %r15
	cmpq	%rax, %rbx
	jne	.L64
	xorl	%eax, %eax
	cmpq	%r14, %r15
	movq	(%rsp), %rdx
	setne	%al
	leal	(%rax,%rax,4), %eax
	jmp	.L52
.L98:
	movq	(%rsp), %rdx
	jmp	.L161
.L163:
	call	__errno_location
	movl	$.LC22, %edx
	movl	(%rax), %ecx
	jmp	.L162
.L47:
	call	__errno_location
	movl	$.LC15, %edx
	movl	(%rax), %ecx
	jmp	.L162
.L173:
	call	__errno_location
	movl	$.LC20, %edx
	movl	(%rax), %ecx
	jmp	.L162
.L103:
	call	__errno_location
	movl	$.LC21, %edx
	movl	(%rax), %ecx
	jmp	.L162
.L50:
	call	__errno_location
	movl	$.LC16, %edx
	movl	(%rax), %ecx
	jmp	.L162
.L172:
	call	__errno_location
	movl	$.LC17, %edx
	movl	(%rax), %ecx
	jmp	.L162
.L166:
	movl	$.LC6, %edi
	call	pbfi_need.part.0
.L165:
	movl	$.LC5, %edi
	call	pbfi_need.part.0
.L169:
	movl	$.LC11, %edi
	call	pbfi_need.part.0
.L35:
	call	__errno_location
	movl	$.LC10, %edx
	movl	(%rax), %ecx
	jmp	.L162
.L168:
	movl	$.LC9, %edi
	call	pbfi_need.part.0
.L167:
	movl	$.LC8, %edi
	call	pbfi_need.part.0
.L175:
	movl	$.LC25, %edi
	call	pbfi_need.part.0
.L104:
	movl	$.LC23, %edi
	call	pbfi_need.part.0
.L38:
	call	__errno_location
	movl	$.LC13, %edx
	movl	(%rax), %ecx
	jmp	.L162
	.cfi_endproc
.LFE30:
	.size	pbfi_saved_608_main, .-pbfi_saved_608_main
	.section	.rodata.str1.1
.LC26:
	.string	"two exact fixed fixtures"
.LC27:
	.string	"packed fixture open"
.LC28:
	.string	"packed fixture allocation"
.LC29:
	.string	"complete packed fixture"
.LC30:
	.string	"packed fixture close"
	.section	.rodata
.LC31:
	.string	"BWGT01"
	.string	""
	.string	""
	.section	.rodata.str1.1
.LC32:
	.string	"fixed packed fixture header"
.LC33:
	.string	"packed guard page"
	.section	.rodata.str1.8
	.align 8
.LC34:
	.string	"PACKED_WEIGHT_EXACT_CAPACITY_V1"
	.section	.rodata.str1.1
.LC35:
	.string	"packed header flush"
.LC36:
	.string	"packed row header"
.LC37:
	.string	"bounded word fixture row"
.LC38:
	.string	"complete packed row payload"
	.section	.rodata.str1.8
	.align 8
.LC39:
	.string	"independent full, prefix and tail bit counts"
	.align 8
.LC40:
	.string	"PW,%u,%u,%u,%u,%u,%u,%u,%u,%u\n"
	.section	.rodata.str1.1
.LC41:
	.string	"complete packed result flush"
	.section	.rodata.str1.8
	.align 8
.LC42:
	.string	"packed and provider-prefix results"
	.align 8
.LC43:
	.string	"complete packed rows and call counts"
	.section	.rodata.str1.1
.LC44:
	.string	"zero inaccessible pointer"
.LC45:
	.string	"PZ,%u,0,%u\n"
	.section	.rodata.str1.8
	.align 8
.LC46:
	.string	"zero packed must not access pointer"
	.section	.rodata.str1.1
.LC47:
	.string	"PZ,%u,1,%u\n"
	.section	.rodata.str1.8
	.align 8
.LC48:
	.string	"zero provider must not access pointer"
	.section	.rodata.str1.1
.LC49:
	.string	"zero pointer unmap"
	.section	.rodata.str1.8
	.align 8
.LC50:
	.string	"PACKED_DONE,%u,%u,%lu,%lu,%lu\n"
	.section	.rodata.str1.1
.LC51:
	.string	"final packed counts"
	.section	.text.startup,"ax",@progbits
	.p2align 4
	.globl	main
	.type	main, @function
main:
.LFB33:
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
	subq	$152, %rsp
	.cfi_def_cfa_offset 208
	cmpl	$3, %edi
	jne	.L272
	movq	%rsi, %rbx
	movl	$2, %edi
	call	pbfi_saved_608_main
	movq	16(%rbx), %rdi
	movl	$.LC7, %esi
	call	fopen
	movq	%rax, %rbx
	testq	%rax, %rax
	je	.L273
	movl	$1048577, %edi
	call	malloc
	movq	%rax, (%rsp)
	testq	%rax, %rax
	je	.L274
	movq	(%rsp), %rdi
	movq	%rbx, %rcx
	movl	$1048577, %edx
	movl	$1, %esi
	call	fread
	movq	%rbx, %rdi
	movq	%rax, %r14
	call	ferror
	testl	%eax, %eax
	jne	.L180
	movq	%rbx, %rdi
	call	feof
	testl	%eax, %eax
	je	.L180
	cmpq	$1048576, %r14
	ja	.L180
	movq	%rbx, %rdi
	call	fclose
	testl	%eax, %eax
	jne	.L275
	cmpq	$15, %r14
	jbe	.L183
	movq	(%rsp), %rbx
	movl	$8, %edx
	movl	$.LC31, %esi
	movq	%rbx, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L183
	movzbl	9(%rbx), %eax
	movzbl	10(%rbx), %edx
	sall	$8, %eax
	sall	$16, %edx
	orl	%edx, %eax
	movzbl	8(%rbx), %edx
	orl	%edx, %eax
	movzbl	11(%rbx), %edx
	sall	$24, %edx
	orl	%edx, %eax
	cmpl	$1414, %eax
	jne	.L183
	movzbl	14(%rbx), %eax
	movzbl	13(%rbx), %edx
	sall	$16, %eax
	sall	$8, %edx
	orl	%edx, %eax
	movzbl	12(%rbx), %edx
	orl	%edx, %eax
	movzbl	15(%rbx), %edx
	sall	$24, %edx
	orl	%edx, %eax
	cmpl	$8200, %eax
	jne	.L183
	movl	$30, %edi
	call	sysconf
	cmpq	$4096, %rax
	jne	.L276
	movl	$.LC34, %edi
	call	puts
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	jne	.L277
	movq	$0, 72(%rsp)
	xorl	%r15d, %r15d
	movl	$16, %r13d
	movl	%r15d, %r10d
	movq	%r13, %r15
	.p2align 4
	.p2align 3
.L186:
	movq	%r14, %rax
	subq	%r15, %rax
	cmpq	$15, %rax
	jbe	.L187
	movq	(%rsp), %rdi
	xorl	%eax, %eax
	xorl	%esi, %esi
	leaq	(%rdi,%r15), %rdx
.L188:
	movzbl	(%rdx,%rax), %edi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %edi
	orl	%edi, %esi
	cmpq	$4, %rax
	jne	.L188
	xorl	%eax, %eax
	xorl	%ebx, %ebx
.L189:
	movzbl	4(%rdx,%rax), %edi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %edi
	orl	%edi, %ebx
	cmpq	$4, %rax
	jne	.L189
	xorl	%eax, %eax
	xorl	%r13d, %r13d
.L190:
	movzbl	8(%rdx,%rax), %edi
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %edi
	orl	%edi, %r13d
	cmpq	$4, %rax
	jne	.L190
	xorl	%eax, %eax
	xorl	%edi, %edi
.L191:
	movzbl	12(%rdx,%rax), %r8d
	leal	0(,%rax,8), %ecx
	addq	$1, %rax
	sall	%cl, %r8d
	orl	%r8d, %edi
	cmpq	$4, %rax
	jne	.L191
	addq	$16, %r15
	cmpl	%r10d, %esi
	jne	.L192
	cmpl	$65537, %ebx
	ja	.L192
	leal	63(%rbx), %eax
	shrl	$6, %eax
	sall	$3, %eax
	cmpl	%r13d, %eax
	jne	.L192
	cmpl	%edi, %ebx
	jb	.L192
	cmpq	%r15, %r14
	jb	.L195
	movq	%r14, %rax
	movl	%r13d, %edx
	subq	%r15, %rax
	cmpq	%rdx, %rax
	jb	.L195
	movq	(%rsp), %rax
	movl	%ebx, %r8d
	andl	$-64, %r8d
	addq	%r15, %rax
	addq	%rdx, %r15
	leal	7(%rbx), %edx
	shrl	$3, %edx
	movl	%edx, %r9d
	testl	%ebx, %ebx
	je	.L197
	xorl	%r12d, %r12d
	xorl	%esi, %esi
	.p2align 5
	.p2align 4
	.p2align 3
.L198:
	movl	%esi, %edx
	movl	%esi, %ecx
	addl	$1, %esi
	shrl	$3, %edx
	andl	$7, %ecx
	movzbl	(%rax,%rdx), %edx
	sarl	%cl, %edx
	andl	$1, %edx
	addl	%edx, %r12d
	cmpl	%esi, %ebx
	jne	.L198
	xorl	%edx, %edx
	testl	%r8d, %r8d
	je	.L199
	xorl	%r11d, %r11d
	.p2align 5
	.p2align 4
	.p2align 3
.L200:
	movl	%r11d, %ecx
	shrl	$3, %ecx
	movzbl	(%rax,%rcx), %esi
	movl	%r11d, %ecx
	addl	$1, %r11d
	andl	$7, %ecx
	sarl	%cl, %esi
	andl	$1, %esi
	addl	%esi, %edx
	cmpl	%r11d, %r8d
	jne	.L200
	cmpl	%ebx, %r8d
	jnb	.L278
.L199:
	movl	%r8d, %ebp
	xorl	%esi, %esi
	.p2align 5
	.p2align 4
	.p2align 3
.L202:
	movl	%ebp, %ecx
	shrl	$3, %ecx
	movzbl	(%rax,%rcx), %r11d
	movl	%ebp, %ecx
	addl	$1, %ebp
	andl	$7, %ecx
	sarl	%cl, %r11d
	andl	$1, %r11d
	addl	%r11d, %esi
	cmpl	%ebp, %ebx
	jne	.L202
.L201:
	cmpl	%r9d, %r13d
	jb	.L204
	cmpl	%r12d, %edi
	jne	.L204
	leal	(%rdx,%rsi), %ecx
	cmpl	%ecx, %edi
	jne	.L204
.L203:
	movl	%edx, 8(%rsp)
	movl	%r9d, %r12d
	xorl	%r13d, %r13d
	movl	%edi, %ebp
	movq	%rax, 16(%rsp)
	movl	%r9d, 28(%rsp)
	movl	%r8d, 24(%rsp)
	movl	%esi, 40(%rsp)
	movl	%ebx, 12(%rsp)
	movq	%r15, %rbx
	movl	%r10d, %r15d
.L212:
	movq	16(%rsp), %rsi
	movl	%r13d, %ecx
	movq	%r12, %rdx
	leaq	80(%rsp), %rdi
	movl	$150, %r8d
	call	pbfi_make.constprop.0
	movq	96(%rsp), %rcx
	movl	12(%rsp), %edx
	movq	%r12, %rsi
	addq	$1, 72(%rsp)
	movq	%rcx, %rdi
	movq	%rcx, 48(%rsp)
	call	native_linux_bitmap_weight_packed
	movq	120(%rsp), %rdx
	movq	88(%rsp), %rsi
	movl	%eax, 44(%rsp)
	movq	104(%rsp), %rax
	movq	%rdx, 56(%rsp)
	movq	%rax, %rdi
	movq	%rsi, 64(%rsp)
	movq	%rax, 32(%rsp)
	call	memcmp
	movq	48(%rsp), %rcx
	testl	%eax, %eax
	jne	.L270
	movl	24(%rsp), %edx
	movq	%r12, %rsi
	movq	%rcx, %rdi
	call	__bitmap_weight
	movq	56(%rsp), %rdx
	movq	64(%rsp), %rsi
	movq	32(%rsp), %rdi
	movl	%eax, 48(%rsp)
	call	memcmp
	testl	%eax, %eax
	jne	.L270
	movl	48(%rsp), %eax
	movl	$.LC40, %edi
	movl	%r13d, %edx
	movl	%r15d, %esi
	pushq	%rax
	.cfi_def_cfa_offset 216
	movl	52(%rsp), %eax
	pushq	%rax
	.cfi_def_cfa_offset 224
	movl	24(%rsp), %eax
	pushq	%rax
	.cfi_def_cfa_offset 232
	xorl	%eax, %eax
	pushq	%rbp
	.cfi_def_cfa_offset 240
	movl	56(%rsp), %r9d
	movl	60(%rsp), %r8d
	movl	44(%rsp), %ecx
	call	printf
	movq	stdout(%rip), %rdi
	addq	$32, %rsp
	.cfi_def_cfa_offset 208
	call	fflush
	testl	%eax, %eax
	jne	.L279
	movl	44(%rsp), %edi
	cmpl	%edi, %ebp
	jne	.L208
	movl	48(%rsp), %eax
	cmpl	%eax, 8(%rsp)
	jne	.L208
	movl	40(%rsp), %esi
	addl	%esi, %eax
	cmpl	%eax, %edi
	jne	.L208
	movq	56(%rsp), %rdx
	movq	64(%rsp), %rsi
	movq	32(%rsp), %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L270
	movq	112(%rsp), %rsi
	movq	80(%rsp), %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L280
	movq	32(%rsp), %rdi
	addl	$1, %r13d
	call	free
	cmpl	$3, %r13d
	jne	.L212
	movl	%r15d, %r10d
	movq	%rbx, %r15
	addl	$1, %r10d
	cmpl	$1414, %r10d
	je	.L281
	cmpq	%r15, %r14
	jnb	.L186
.L187:
	movl	$.LC36, %edi
	call	pbfi_need.part.0
	.p2align 4,,10
	.p2align 3
.L197:
	testl	%edi, %edi
	jne	.L204
	xorl	%esi, %esi
	xorl	%edx, %edx
	jmp	.L203
	.p2align 4,,10
	.p2align 3
.L278:
	xorl	%esi, %esi
	jmp	.L201
.L281:
	cmpq	%rbx, %r14
	jne	.L226
	cmpq	$4242, 72(%rsp)
	jne	.L226
	xorl	%r9d, %r9d
	orl	$-1, %r8d
	movl	$34, %ecx
	xorl	%edx, %edx
	movl	$4096, %esi
	xorl	%edi, %edi
	call	mmap
	movq	%rax, %rbx
	cmpq	$-1, %rax
	je	.L282
	movq	%rbx, 88(%rsp)
	xorl	%eax, %eax
	movq	%rax, 80(%rsp)
	movl	$4242, %eax
.L219:
	leaq	1(%rax), %r12
	xorl	%edx, %edx
	leal	-4242(%rax), %r13d
	xorl	%esi, %esi
	movq	-33864(%rsp,%r12,8), %r14
	movq	%r14, %rdi
	call	native_linux_bitmap_weight_packed
	movl	%r13d, %esi
	movl	$.LC45, %edi
	movl	%eax, %edx
	movl	%eax, %ebp
	xorl	%eax, %eax
	call	printf
	movq	stdout(%rip), %rdi
	call	fflush
	orl	%eax, %ebp
	jne	.L283
	xorl	%edx, %edx
	xorl	%esi, %esi
	movq	%r14, %rdi
	call	__bitmap_weight
	movl	%r13d, %esi
	movl	$.LC47, %edi
	movl	%eax, %edx
	movl	%eax, %ebp
	xorl	%eax, %eax
	call	printf
	movq	stdout(%rip), %rdi
	call	fflush
	orl	%eax, %ebp
	jne	.L284
	movl	$4243, %eax
	cmpq	$4244, %r12
	jne	.L219
	movl	$4096, %esi
	movq	%rbx, %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L285
	movl	$.LC50, %edi
	xorl	%eax, %eax
	movl	$4244, %ecx
	movl	$8488, %r9d
	movl	$4244, %r8d
	movl	$3, %edx
	movl	$1414, %esi
	call	printf
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	jne	.L286
	movq	(%rsp), %rdi
	call	free
	addq	$152, %rsp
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
.L270:
	.cfi_restore_state
	call	__errno_location
	movl	$.LC18, %edx
	movl	(%rax), %ecx
.L271:
	movq	stderr(%rip), %rdi
	movl	$.LC0, %esi
	xorl	%eax, %eax
	call	fprintf
	movl	$1, %edi
	call	exit
.L208:
	movl	$.LC42, %edi
	call	pbfi_need.part.0
.L279:
	movl	$.LC41, %edi
	call	pbfi_need.part.0
.L280:
	call	__errno_location
	movl	$.LC22, %edx
	movl	(%rax), %ecx
	jmp	.L271
.L192:
	movl	$.LC37, %edi
	call	pbfi_need.part.0
.L204:
	movl	$.LC39, %edi
	call	pbfi_need.part.0
.L195:
	movl	$.LC38, %edi
	call	pbfi_need.part.0
.L277:
	movl	$.LC35, %edi
	call	pbfi_need.part.0
.L286:
	movl	$.LC51, %edi
	call	pbfi_need.part.0
.L282:
	movl	$.LC44, %edi
	call	pbfi_need.part.0
.L283:
	movl	$.LC46, %edi
	call	pbfi_need.part.0
.L284:
	movl	$.LC48, %edi
	call	pbfi_need.part.0
.L285:
	movl	$.LC49, %edi
	call	pbfi_need.part.0
.L276:
	movl	$.LC33, %edi
	call	pbfi_need.part.0
.L183:
	movl	$.LC32, %edi
	call	pbfi_need.part.0
.L275:
	movl	$.LC30, %edi
	call	pbfi_need.part.0
.L180:
	movl	$.LC29, %edi
	call	pbfi_need.part.0
.L274:
	movl	$.LC28, %edi
	call	pbfi_need.part.0
.L273:
	movl	$.LC27, %edi
	call	pbfi_need.part.0
.L272:
	movl	$.LC26, %edi
	call	pbfi_need.part.0
.L226:
	movl	$.LC43, %edi
	call	pbfi_need.part.0
	.cfi_endproc
.LFE33:
	.size	main, .-main
	.ident	"GCC: (Debian 14.2.0-19) 14.2.0"
	.section	.note.GNU-stack,"",@progbits
