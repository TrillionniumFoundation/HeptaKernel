	.file	"boundary.c"
	.text
	.section	.rodata.str1.8,"aMS",@progbits,1
	.align 8
.LC0:
	.string	"packed find-bit boundary refusal: %s\n"
	.text
	.p2align 4
	.type	require.part.0, @function
require.part.0:
.LFB25:
	.cfi_startproc
	subq	$8, %rsp
	.cfi_def_cfa_offset 16
	movq	%rdi, %rdx
	movq	stderr(%rip), %rdi
	xorl	%eax, %eax
	movl	$.LC0, %esi
	call	fprintf
	movl	$1, %edi
	call	exit
	.cfi_endproc
.LFE25:
	.size	require.part.0, .-require.part.0
	.section	.rodata.str1.1,"aMS",@progbits,1
.LC1:
	.string	"bounded page size"
.LC2:
	.string	"guard mapping"
.LC3:
	.string	"FIND_BIT_PACKED_BOUNDARY_V1"
.LC4:
	.string	"fixed finite row extent"
.LC5:
	.string	"fixture write phase"
.LC6:
	.string	"immutable exact tail"
.LC7:
	.string	"literal expected result"
.LC8:
	.string	"immutable input bytes"
.LC9:
	.string	"ROW,%zu,%lu,%lu,%lu,%lu\n"
.LC10:
	.string	"empty first set"
.LC11:
	.string	"empty first zero"
.LC12:
	.string	"equal set offset"
.LC13:
	.string	"equal zero offset"
.LC14:
	.string	"max set offset"
.LC15:
	.string	"max zero offset"
.LC16:
	.string	"past set offset"
.LC17:
	.string	"past zero offset"
.LC18:
	.string	"guard release"
.LC19:
	.string	"DONE,26,8,112"
	.section	.text.startup,"ax",@progbits
	.p2align 4
	.globl	main
	.type	main, @function
main:
.LFB24:
	.cfi_startproc
	pushq	%r15
	.cfi_def_cfa_offset 16
	.cfi_offset 15, -16
	movl	$30, %edi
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
	subq	$136, %rsp
	.cfi_def_cfa_offset 192
	call	sysconf
	movq	%rax, %r14
	subq	$4096, %rax
	cmpq	$61440, %rax
	ja	.L36
	leaq	(%r14,%r14), %rax
	xorl	%r9d, %r9d
	movl	$-1, %r8d
	xorl	%edx, %edx
	leaq	(%rax,%r14), %r12
	movl	$34, %ecx
	xorl	%edi, %edi
	movq	%rax, 48(%rsp)
	movq	%r12, %rsi
	call	mmap
	movq	%rax, 40(%rsp)
	cmpq	$-1, %rax
	je	.L37
	movl	$.LC3, %edi
	xorl	%r13d, %r13d
	xorl	%r15d, %r15d
	call	puts
	movq	40(%rsp), %rax
	movq	%r14, 8(%rsp)
	movq	%r12, 56(%rsp)
	addq	%r14, %rax
	movq	%rax, (%rsp)
	.p2align 4
	.p2align 3
.L14:
	movq	cases(%r13), %r12
	xorl	%ebx, %ebx
	movq	%r12, %rax
	testb	$7, %r12b
	setne	%bl
	shrq	$3, %rax
	addq	%rax, %rbx
	cmpq	$17, %rbx
	ja	.L38
	movq	8(%rsp), %rsi
	movq	(%rsp), %rdi
	movl	$3, %edx
	call	mprotect
	testl	%eax, %eax
	jne	.L39
	movq	8(%rsp), %rdx
	movq	(%rsp), %rdi
	movl	$165, %esi
	call	memset
	movq	48(%rsp), %rbp
	movq	40(%rsp), %rax
	subq	%rbx, %rbp
	addq	%rax, %rbp
	testq	%rbx, %rbx
	jne	.L40
.L9:
	movq	8(%rsp), %rsi
	movq	(%rsp), %rdi
	movl	$1, %edx
	call	mprotect
	testl	%eax, %eax
	jne	.L41
	movq	%r12, %rdx
	movq	%rbx, %rsi
	movq	%rbp, %rdi
	call	native_linux_find_first_bit_packed
	movq	%r12, %rdx
	movq	%rbx, %rsi
	movq	%rbp, %rdi
	movq	%rax, 24(%rsp)
	movq	%rax, 96(%rsp)
	call	native_linux_find_first_zero_bit_packed
	movq	%r12, %rdx
	movq	%rbx, %rsi
	movq	%rbp, %rdi
	movq	cases+8(%r13), %rcx
	movq	%rax, 32(%rsp)
	movq	%rax, 104(%rsp)
	movq	%rcx, 16(%rsp)
	call	native_linux_find_next_bit_packed
	movq	16(%rsp), %rcx
	movq	%r12, %rdx
	movq	%rbx, %rsi
	movq	%rbp, %rdi
	movq	%rax, 112(%rsp)
	movq	%rax, %r14
	call	native_linux_find_next_zero_bit_packed
	xorl	%edx, %edx
	leaq	96(%rsp), %rcx
	movq	%rax, 120(%rsp)
	movq	%rax, %r12
.L12:
	movq	cases+24(%r13,%rdx), %rax
	cmpq	%rax, (%rcx,%rdx)
	jne	.L42
	addq	$8, %rdx
	cmpq	$32, %rdx
	jne	.L12
	testq	%rbx, %rbx
	je	.L13
	leaq	64(%rsp), %rsi
	movq	%rbx, %rdx
	movq	%rbp, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L43
.L13:
	movq	32(%rsp), %rcx
	movq	24(%rsp), %rdx
	movq	%r15, %rsi
	movq	%r12, %r9
	movq	%r14, %r8
	movl	$.LC9, %edi
	xorl	%eax, %eax
	addq	$1, %r15
	call	printf
	addq	$56, %r13
	cmpq	$26, %r15
	jne	.L14
	movq	40(%rsp), %rdi
	xorl	%edx, %edx
	xorl	%esi, %esi
	movq	56(%rsp), %r12
	call	native_linux_find_first_bit_packed
	testq	%rax, %rax
	jne	.L44
	movq	40(%rsp), %rdi
	xorl	%edx, %edx
	xorl	%esi, %esi
	call	native_linux_find_first_zero_bit_packed
	testq	%rax, %rax
	jne	.L45
	movq	40(%rsp), %rdi
	xorl	%esi, %esi
	movl	$63, %ecx
	movl	$63, %edx
	call	native_linux_find_next_bit_packed
	cmpq	$63, %rax
	jne	.L46
	movq	40(%rsp), %rdi
	xorl	%esi, %esi
	movl	$63, %ecx
	movl	$63, %edx
	call	native_linux_find_next_zero_bit_packed
	cmpq	$63, %rax
	jne	.L47
	movq	40(%rsp), %rdi
	xorl	%esi, %esi
	movl	$65, %edx
	movq	$-1, %rcx
	call	native_linux_find_next_bit_packed
	cmpq	$65, %rax
	jne	.L48
	movq	40(%rsp), %rdi
	xorl	%esi, %esi
	movl	$65, %edx
	movq	$-1, %rcx
	call	native_linux_find_next_zero_bit_packed
	cmpq	$65, %rax
	jne	.L49
	movq	40(%rsp), %rdi
	xorl	%esi, %esi
	movl	$65, %ecx
	movl	$64, %edx
	call	native_linux_find_next_bit_packed
	cmpq	$64, %rax
	jne	.L50
	movq	40(%rsp), %rdi
	xorl	%esi, %esi
	movl	$65, %ecx
	movl	$64, %edx
	call	native_linux_find_next_zero_bit_packed
	cmpq	$64, %rax
	jne	.L51
	movq	40(%rsp), %rdi
	movq	%r12, %rsi
	call	munmap
	testl	%eax, %eax
	jne	.L52
	movl	$.LC19, %edi
	call	puts
	addq	$136, %rsp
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
.L40:
	.cfi_restore_state
	movzbl	cases+16(%r13), %esi
	movq	%rbx, %rdx
	movq	%rbp, %rdi
	call	memset
	leaq	64(%rsp), %rdi
	movq	%rbx, %rdx
	movq	%rbp, %rsi
	movzbl	cases+17(%r13), %eax
	movb	%al, -1(%rbp,%rbx)
	call	memcpy
	jmp	.L9
.L42:
	movl	$.LC7, %edi
	call	require.part.0
.L41:
	movl	$.LC6, %edi
	call	require.part.0
.L39:
	movl	$.LC5, %edi
	call	require.part.0
.L38:
	movl	$.LC4, %edi
	call	require.part.0
.L43:
	movl	$.LC8, %edi
	call	require.part.0
.L44:
	movl	$.LC10, %edi
	call	require.part.0
.L46:
	movl	$.LC12, %edi
	call	require.part.0
.L45:
	movl	$.LC11, %edi
	call	require.part.0
.L37:
	movl	$.LC2, %edi
	call	require.part.0
.L36:
	movl	$.LC1, %edi
	call	require.part.0
.L52:
	movl	$.LC18, %edi
	call	require.part.0
.L51:
	movl	$.LC17, %edi
	call	require.part.0
.L50:
	movl	$.LC16, %edi
	call	require.part.0
.L49:
	movl	$.LC15, %edi
	call	require.part.0
.L48:
	movl	$.LC14, %edi
	call	require.part.0
.L47:
	movl	$.LC13, %edi
	call	require.part.0
	.cfi_endproc
.LFE24:
	.size	main, .-main
	.section	.rodata
	.align 32
	.type	cases, @object
	.size	cases, 1456
cases:
	.quad	0
	.quad	0
	.byte	0
	.byte	0
	.zero	6
	.quad	0
	.quad	0
	.quad	0
	.quad	0
	.quad	1
	.quad	0
	.byte	0
	.byte	0
	.zero	6
	.quad	1
	.quad	0
	.quad	1
	.quad	0
	.quad	7
	.quad	0
	.byte	0
	.byte	-128
	.zero	6
	.quad	7
	.quad	0
	.quad	7
	.quad	0
	.quad	8
	.quad	7
	.byte	0
	.byte	-128
	.zero	6
	.quad	7
	.quad	0
	.quad	7
	.quad	8
	.quad	16
	.quad	15
	.byte	0
	.byte	-128
	.zero	6
	.quad	15
	.quad	0
	.quad	15
	.quad	16
	.quad	24
	.quad	23
	.byte	0
	.byte	-128
	.zero	6
	.quad	23
	.quad	0
	.quad	23
	.quad	24
	.quad	32
	.quad	31
	.byte	0
	.byte	-128
	.zero	6
	.quad	31
	.quad	0
	.quad	31
	.quad	32
	.quad	40
	.quad	39
	.byte	0
	.byte	-128
	.zero	6
	.quad	39
	.quad	0
	.quad	39
	.quad	40
	.quad	48
	.quad	47
	.byte	0
	.byte	-128
	.zero	6
	.quad	47
	.quad	0
	.quad	47
	.quad	48
	.quad	56
	.quad	55
	.byte	0
	.byte	-128
	.zero	6
	.quad	55
	.quad	0
	.quad	55
	.quad	56
	.quad	57
	.quad	56
	.byte	0
	.byte	2
	.zero	6
	.quad	57
	.quad	0
	.quad	57
	.quad	56
	.quad	63
	.quad	62
	.byte	0
	.byte	-128
	.zero	6
	.quad	63
	.quad	0
	.quad	63
	.quad	62
	.quad	64
	.quad	63
	.byte	0
	.byte	-128
	.zero	6
	.quad	63
	.quad	0
	.quad	63
	.quad	64
	.quad	65
	.quad	63
	.byte	0
	.byte	1
	.zero	6
	.quad	64
	.quad	0
	.quad	64
	.quad	63
	.quad	65
	.quad	64
	.byte	0
	.byte	-128
	.zero	6
	.quad	65
	.quad	0
	.quad	65
	.quad	64
	.quad	65
	.quad	64
	.byte	-1
	.byte	-2
	.zero	6
	.quad	0
	.quad	64
	.quad	65
	.quad	64
	.quad	65
	.quad	64
	.byte	-1
	.byte	127
	.zero	6
	.quad	0
	.quad	65
	.quad	64
	.quad	65
	.quad	65
	.quad	0
	.byte	-1
	.byte	0
	.zero	6
	.quad	0
	.quad	64
	.quad	0
	.quad	64
	.quad	71
	.quad	70
	.byte	0
	.byte	64
	.zero	6
	.quad	70
	.quad	0
	.quad	70
	.quad	71
	.quad	72
	.quad	71
	.byte	0
	.byte	-128
	.zero	6
	.quad	71
	.quad	0
	.quad	71
	.quad	72
	.quad	120
	.quad	119
	.byte	0
	.byte	-128
	.zero	6
	.quad	119
	.quad	0
	.quad	119
	.quad	120
	.quad	121
	.quad	120
	.byte	0
	.byte	1
	.zero	6
	.quad	120
	.quad	0
	.quad	120
	.quad	121
	.quad	127
	.quad	126
	.byte	0
	.byte	-128
	.zero	6
	.quad	127
	.quad	0
	.quad	127
	.quad	126
	.quad	128
	.quad	127
	.byte	0
	.byte	-128
	.zero	6
	.quad	127
	.quad	0
	.quad	127
	.quad	128
	.quad	129
	.quad	127
	.byte	0
	.byte	1
	.zero	6
	.quad	128
	.quad	0
	.quad	128
	.quad	127
	.quad	129
	.quad	128
	.byte	-1
	.byte	-2
	.zero	6
	.quad	0
	.quad	128
	.quad	129
	.quad	128
	.ident	"GCC: (Debian 14.2.0-19) 14.2.0"
	.section	.note.GNU-stack,"",@progbits
