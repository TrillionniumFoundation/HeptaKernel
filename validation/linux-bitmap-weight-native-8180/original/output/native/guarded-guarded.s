	.file	"guarded.c"
	.text
	.section	.rodata.str1.1,"aMS",@progbits,1
.LC0:
	.string	"BITMAP_WEIGHT_FAILURE %s\n"
	.text
	.p2align 4
	.type	fail, @function
fail:
.LFB34:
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
.LFE34:
	.size	fail, .-fail
	.p2align 4
	.globl	__sw_hweight32
	.type	__sw_hweight32, @function
__sw_hweight32:
.LFB27:
	.cfi_startproc
	movl	%edi, %eax
	shrl	%eax
	andl	$1431655765, %eax
	subl	%eax, %edi
	movl	%edi, %edx
	shrl	$2, %edi
	andl	$858993459, %edx
	andl	$858993459, %edi
	addl	%edi, %edx
	movl	%edx, %eax
	shrl	$4, %eax
	addl	%edx, %eax
	andl	$252645135, %eax
	movl	%eax, %edx
	shrl	$8, %edx
	addl	%eax, %edx
	movl	%edx, %eax
	shrl	$16, %eax
	addl	%edx, %eax
	movzbl	%al, %eax
	ret
	.cfi_endproc
.LFE27:
	.size	__sw_hweight32, .-__sw_hweight32
	.p2align 4
	.globl	__sw_hweight16
	.type	__sw_hweight16, @function
__sw_hweight16:
.LFB28:
	.cfi_startproc
	movl	%edi, %eax
	shrl	%eax
	andl	$21845, %eax
	subl	%eax, %edi
	movl	%edi, %eax
	shrl	$2, %edi
	andl	$13107, %eax
	andl	$13107, %edi
	addl	%edi, %eax
	movl	%eax, %edx
	shrl	$4, %edx
	addl	%eax, %edx
	andl	$3855, %edx
	movl	%edx, %eax
	shrl	$8, %eax
	addl	%edx, %eax
	movzbl	%al, %eax
	ret
	.cfi_endproc
.LFE28:
	.size	__sw_hweight16, .-__sw_hweight16
	.p2align 4
	.globl	__sw_hweight8
	.type	__sw_hweight8, @function
__sw_hweight8:
.LFB29:
	.cfi_startproc
	movl	%edi, %eax
	shrl	%eax
	andl	$85, %eax
	subl	%eax, %edi
	movl	%edi, %edx
	shrl	$2, %edi
	andl	$51, %edx
	andl	$51, %edi
	addl	%edi, %edx
	movl	%edx, %eax
	shrl	$4, %eax
	addl	%edx, %eax
	andl	$15, %eax
	ret
	.cfi_endproc
.LFE29:
	.size	__sw_hweight8, .-__sw_hweight8
	.p2align 4
	.globl	__sw_hweight64
	.type	__sw_hweight64, @function
__sw_hweight64:
.LFB30:
	.cfi_startproc
	movabsq	$6148914691236517205, %rdx
	movq	%rdi, %rax
	shrq	%rax
	andq	%rdx, %rax
	subq	%rax, %rdi
	movabsq	$3689348814741910323, %rax
	movq	%rdi, %rdx
	shrq	$2, %rdi
	andq	%rax, %rdx
	andq	%rax, %rdi
	addq	%rdi, %rdx
	movq	%rdx, %rax
	shrq	$4, %rax
	addq	%rdx, %rax
	movabsq	$1085102592571150095, %rdx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	$8, %rdx
	addq	%rdx, %rax
	movq	%rax, %rdx
	shrq	$16, %rdx
	addq	%rax, %rdx
	movq	%rdx, %rax
	shrq	$32, %rax
	addq	%rdx, %rax
	movzbl	%al, %eax
	ret
	.cfi_endproc
.LFE30:
	.size	__sw_hweight64, .-__sw_hweight64
	.p2align 4
	.globl	linux_reference___bitmap_weight
	.type	linux_reference___bitmap_weight, @function
linux_reference___bitmap_weight:
.LFB32:
	.cfi_startproc
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	movq	%rdi, %r11
	movl	%esi, %ecx
	pushq	%rbx
	.cfi_def_cfa_offset 24
	.cfi_offset 3, -24
	movl	%esi, %ebx
	shrl	$6, %ebx
	je	.L12
	movl	%ebx, %eax
	movq	%rdi, %rdx
	xorl	%esi, %esi
	movabsq	$6148914691236517205, %r9
	movabsq	$1085102592571150095, %r8
	leaq	(%rdi,%rax,8), %r10
	movabsq	$3689348814741910323, %rdi
	.p2align 4
	.p2align 3
.L10:
	movq	(%rdx), %rax
	addq	$8, %rdx
	movq	%rax, %rbp
	shrq	%rbp
	andq	%r9, %rbp
	subq	%rbp, %rax
	movq	%rax, %rbp
	shrq	$2, %rax
	andq	%rdi, %rax
	andq	%rdi, %rbp
	addq	%rax, %rbp
	movq	%rbp, %rax
	shrq	$4, %rax
	addq	%rbp, %rax
	andq	%r8, %rax
	movq	%rax, %rbp
	shrq	$8, %rbp
	addq	%rbp, %rax
	movq	%rax, %rbp
	shrq	$16, %rbp
	addq	%rbp, %rax
	movq	%rax, %rbp
	shrq	$32, %rbp
	addq	%rbp, %rax
	movzbl	%al, %eax
	addl	%eax, %esi
	cmpq	%r10, %rdx
	jne	.L10
.L9:
	testb	$63, %cl
	je	.L8
	negl	%ecx
	movl	%ebx, %ebx
	movq	$-1, %rax
	shrq	%cl, %rax
	andq	(%r11,%rbx,8), %rax
	movabsq	$6148914691236517205, %rcx
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
	movabsq	$3689348814741910323, %rcx
	subq	%rdx, %rax
	movq	%rax, %rdx
	shrq	$2, %rax
	andq	%rcx, %rax
	andq	%rcx, %rdx
	addq	%rax, %rdx
	movq	%rdx, %rax
	shrq	$4, %rax
	addq	%rdx, %rax
	movabsq	$1085102592571150095, %rdx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	$8, %rdx
	addq	%rdx, %rax
	movq	%rax, %rdx
	shrq	$16, %rdx
	addq	%rdx, %rax
	movq	%rax, %rdx
	shrq	$32, %rdx
	addq	%rdx, %rax
	movzbl	%al, %eax
	addl	%eax, %esi
.L8:
	movl	%esi, %eax
	popq	%rbx
	.cfi_remember_state
	.cfi_def_cfa_offset 16
	popq	%rbp
	.cfi_def_cfa_offset 8
	ret
	.p2align 4,,10
	.p2align 3
.L12:
	.cfi_restore_state
	xorl	%esi, %esi
	jmp	.L9
	.cfi_endproc
.LFE32:
	.size	linux_reference___bitmap_weight, .-linux_reference___bitmap_weight
	.p2align 4
	.type	reference_constant, @function
reference_constant:
.LFB39:
	.cfi_startproc
	cmpl	$64, %esi
	ja	.L19
	movl	%esi, %esi
	jmp	*.L21(,%rsi,8)
	.section	.rodata
	.align 8
	.align 4
.L21:
	.quad	.L85
	.quad	.L84
	.quad	.L83
	.quad	.L82
	.quad	.L81
	.quad	.L80
	.quad	.L79
	.quad	.L78
	.quad	.L77
	.quad	.L76
	.quad	.L75
	.quad	.L74
	.quad	.L73
	.quad	.L72
	.quad	.L71
	.quad	.L70
	.quad	.L69
	.quad	.L68
	.quad	.L67
	.quad	.L66
	.quad	.L65
	.quad	.L64
	.quad	.L63
	.quad	.L62
	.quad	.L61
	.quad	.L60
	.quad	.L59
	.quad	.L58
	.quad	.L57
	.quad	.L56
	.quad	.L55
	.quad	.L54
	.quad	.L53
	.quad	.L52
	.quad	.L51
	.quad	.L50
	.quad	.L49
	.quad	.L48
	.quad	.L47
	.quad	.L46
	.quad	.L45
	.quad	.L44
	.quad	.L43
	.quad	.L42
	.quad	.L41
	.quad	.L40
	.quad	.L39
	.quad	.L38
	.quad	.L37
	.quad	.L36
	.quad	.L35
	.quad	.L34
	.quad	.L33
	.quad	.L32
	.quad	.L31
	.quad	.L30
	.quad	.L29
	.quad	.L28
	.quad	.L27
	.quad	.L26
	.quad	.L25
	.quad	.L24
	.quad	.L23
	.quad	.L22
	.quad	.L20
	.text
	.p2align 4,,10
	.p2align 3
.L22:
	movabsq	$9223372036854775807, %rax
	andq	(%rdi), %rax
	.p2align 4
	.p2align 3
.L88:
	movabsq	$6148914691236517205, %rcx
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
.L87:
	movabsq	$3689348814741910323, %rcx
	subq	%rdx, %rax
	movq	%rax, %rdx
	shrq	$2, %rax
	andq	%rcx, %rdx
	andq	%rcx, %rax
	addq	%rdx, %rax
	movq	%rax, %rdx
	shrq	$4, %rdx
	addq	%rax, %rdx
	movabsq	$1085102592571150095, %rax
	andq	%rax, %rdx
	movq	%rdx, %rax
	shrq	$8, %rax
	addq	%rax, %rdx
	movq	%rdx, %rax
	shrq	$16, %rax
	addq	%rax, %rdx
	movq	%rdx, %rax
	shrq	$32, %rax
	addq	%rdx, %rax
	movzbl	%al, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L23:
	movabsq	$4611686018427387903, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L24:
	movabsq	$2305843009213693951, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L25:
	movabsq	$1152921504606846975, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L26:
	movabsq	$576460752303423487, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L27:
	movabsq	$288230376151711743, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L28:
	movabsq	$144115188075855871, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L29:
	movabsq	$72057594037927935, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L30:
	movabsq	$36028797018963967, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L31:
	movabsq	$18014398509481983, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L32:
	movabsq	$9007199254740991, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L33:
	movabsq	$4503599627370495, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L34:
	movabsq	$2251799813685247, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L35:
	movabsq	$1125899906842623, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L36:
	movabsq	$562949953421311, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L37:
	movabsq	$281474976710655, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L38:
	movabsq	$140737488355327, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L39:
	movabsq	$70368744177663, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L40:
	movabsq	$35184372088831, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L41:
	movabsq	$17592186044415, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L42:
	movabsq	$8796093022207, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L43:
	movabsq	$4398046511103, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L44:
	movabsq	$2199023255551, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L45:
	movabsq	$1099511627775, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L46:
	movabsq	$549755813887, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L47:
	movabsq	$274877906943, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L48:
	movabsq	$137438953471, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L49:
	movabsq	$68719476735, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L50:
	movabsq	$34359738367, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L51:
	movabsq	$17179869183, %rax
	andq	(%rdi), %rax
	jmp	.L88
	.p2align 4,,10
	.p2align 3
.L52:
	movabsq	$8589934591, %rax
	andq	(%rdi), %rax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1431655765, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L53:
	movl	(%rdi), %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1431655765, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L54:
	movq	(%rdi), %rax
	andl	$2147483647, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$357913941, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L55:
	movq	(%rdi), %rax
	andl	$1073741823, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$357913941, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L56:
	movq	(%rdi), %rax
	andl	$536870911, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$89478485, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L57:
	movq	(%rdi), %rax
	andl	$268435455, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$89478485, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L58:
	movq	(%rdi), %rax
	andl	$134217727, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$22369621, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L59:
	movq	(%rdi), %rax
	andl	$67108863, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$22369621, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L60:
	movq	(%rdi), %rax
	andl	$33554431, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5592405, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L61:
	movq	(%rdi), %rax
	andl	$16777215, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5592405, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L62:
	movq	(%rdi), %rax
	andl	$8388607, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1398101, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L63:
	movq	(%rdi), %rax
	andl	$4194303, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1398101, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L64:
	movq	(%rdi), %rax
	andl	$2097151, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$349525, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L65:
	movq	(%rdi), %rax
	andl	$1048575, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$349525, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L66:
	movq	(%rdi), %rax
	andl	$524287, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$87381, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L67:
	movq	(%rdi), %rax
	andl	$262143, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$87381, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L68:
	movq	(%rdi), %rax
	andl	$131071, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21845, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L69:
	movzwl	(%rdi), %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21845, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L70:
	movq	(%rdi), %rax
	andl	$32767, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5461, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L71:
	movq	(%rdi), %rax
	andl	$16383, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5461, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L72:
	movq	(%rdi), %rax
	andl	$8191, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1365, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L73:
	movq	(%rdi), %rax
	andl	$4095, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1365, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L74:
	movq	(%rdi), %rax
	andl	$2047, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$341, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L75:
	movq	(%rdi), %rax
	andl	$1023, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$341, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L76:
	movq	(%rdi), %rax
	andl	$511, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$85, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L77:
	movzbl	(%rdi), %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$85, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L78:
	movq	(%rdi), %rax
	andl	$127, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L79:
	movq	(%rdi), %rax
	andl	$63, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L80:
	movq	(%rdi), %rax
	andl	$31, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L81:
	movq	(%rdi), %rax
	andl	$15, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L82:
	movq	(%rdi), %rax
	andl	$7, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1, %edx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L83:
	movq	(%rdi), %rax
	andl	$3, %eax
	movq	%rax, %rdx
	shrq	%rdx
	jmp	.L87
	.p2align 4,,10
	.p2align 3
.L84:
	movq	(%rdi), %rax
	andl	$1, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L85:
	xorl	%esi, %esi
	jmp	linux_reference___bitmap_weight
	.p2align 4,,10
	.p2align 3
.L20:
	movq	(%rdi), %rax
	jmp	.L88
.L19:
	jmp	linux_reference___bitmap_weight
	.cfi_endproc
.LFE39:
	.size	reference_constant, .-reference_constant
	.section	.rodata.str1.1
.LC1:
	.string	"one fixed fixture path"
.LC2:
	.string	"rb"
.LC3:
	.string	"fixture open"
.LC4:
	.string	"incomplete fixed fixture"
	.section	.rodata
.LC5:
	.string	"BWGT01"
	.string	""
	.string	""
	.section	.rodata.str1.1
.LC6:
	.string	"fixture header"
.LC7:
	.string	"page geometry"
.LC8:
	.string	"guard mapping"
.LC9:
	.string	"snapshot"
.LC10:
	.string	"BITMAP_WEIGHT_GUARDED_V1\n"
.LC11:
	.string	"fixture row"
.LC12:
	.string	"independent bit oracle"
	.section	.rodata.str1.8,"aMS",@progbits,1
	.align 8
.LC13:
	.string	"original Linux generic/public/constant reference"
	.section	.rodata.str1.1
.LC14:
	.string	"writable fixture placement"
.LC15:
	.string	"immutable fixture placement"
	.section	.rodata.str1.8
	.align 8
.LC16:
	.string	"HIA result or read-only memory"
	.align 8
.LC17:
	.string	"ROW,%u,%u,%u,%u,%u,%u,%u,%016lx\n"
	.section	.rodata.str1.1
.LC18:
	.string	"complete fixture EOF"
.LC19:
	.string	"inaccessible zero-size view"
.LC20:
	.string	"ZERO,%u,%u,0\n"
.LC21:
	.string	"original zero-size reference"
.LC22:
	.string	"DONE,1414,3,2,4,8488\n"
.LC23:
	.string	"final release"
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
	subq	$16552, %rsp
	.cfi_def_cfa_offset 16608
	cmpl	$2, %edi
	jne	.L148
	movq	8(%rsi), %rdi
	movl	$.LC2, %esi
	call	fopen
	movq	%rax, 56(%rsp)
	testq	%rax, %rax
	je	.L149
	leaq	96(%rsp), %rbx
	movq	56(%rsp), %rcx
	movl	$16, %edx
	movl	$1, %esi
	movq	%rbx, %rdi
	call	fread
	cmpq	$16, %rax
	jne	.L99
	movl	$8, %edx
	movl	$.LC5, %esi
	movq	%rbx, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L93
	cmpl	$1414, 104(%rsp)
	jne	.L93
	cmpl	$8200, 108(%rsp)
	jne	.L93
	movl	$30, %edi
	call	sysconf
	movq	%rax, %r14
	testq	%rax, %rax
	jle	.L95
	testb	$7, %al
	jne	.L95
	leaq	8215(%rax), %r15
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	xorl	%edi, %edi
	movq	%r15, %rax
	movl	$-1, %r8d
	movl	$34, %ecx
	divq	%r14
	subq	%rdx, %r15
	xorl	%edx, %edx
	leaq	(%r15,%r14,2), %r13
	movq	%r13, %rsi
	call	mmap
	movq	%rax, %rbp
	cmpq	$-1, %rax
	je	.L150
	movq	%r15, %rdi
	addq	%rax, %r14
	call	malloc
	movq	%rax, 24(%rsp)
	testq	%rax, %rax
	je	.L151
	movl	$.LC10, %edi
	xorl	%eax, %eax
	call	printf
	movl	$0, 16(%rsp)
	movq	%r13, 64(%rsp)
	movq	%rbp, 72(%rsp)
	.p2align 4
	.p2align 3
.L118:
	movq	56(%rsp), %rcx
	movl	$16, %edx
	movl	$1, %esi
	leaq	112(%rsp), %rdi
	call	fread
	cmpq	$16, %rax
	jne	.L99
	movl	116(%rsp), %eax
	movl	120(%rsp), %edi
	movl	124(%rsp), %ebp
	movl	16(%rsp), %ebx
	movq	%rax, %r13
	addq	$63, %rax
	movl	%edi, 20(%rsp)
	shrq	$6, %rax
	salq	$3, %rax
	cmpl	%ebx, 112(%rsp)
	jne	.L100
	cmpl	$65537, %r13d
	ja	.L100
	movq	%rdi, 8(%rsp)
	cmpq	%rax, %rdi
	jne	.L100
	cmpl	%ebp, %r13d
	jb	.L100
	movq	8(%rsp), %rbx
	movq	56(%rsp), %rcx
	movl	$1, %esi
	leaq	8336(%rsp), %rdi
	movq	%rbx, %rdx
	call	fread
	cmpq	%rax, %rbx
	jne	.L99
	xorl	%esi, %esi
	testl	%r13d, %r13d
	je	.L103
	xorl	%edx, %edx
	.p2align 6
	.p2align 4
	.p2align 3
.L104:
	movl	%edx, %eax
	movl	%edx, %ecx
	addl	$1, %edx
	shrl	$3, %eax
	andl	$7, %ecx
	movzbl	8336(%rsp,%rax), %eax
	sarl	%cl, %eax
	andl	$1, %eax
	addl	%eax, %esi
	cmpl	%edx, %r13d
	jne	.L104
.L103:
	cmpl	%esi, %ebp
	jne	.L152
	xorl	%esi, %esi
	movl	$8200, %edx
	leaq	128(%rsp), %rdi
	call	memset
	movq	8(%rsp), %rbx
	leaq	8336(%rsp), %rsi
	leaq	128(%rsp), %rdi
	movq	%rbx, %rdx
	call	memcpy
	movl	%r13d, %esi
	movl	%r13d, 92(%rsp)
	leaq	128(%rsp), %rdi
	call	linux_reference___bitmap_weight
	cmpl	%ebp, %eax
	jne	.L106
	movl	92(%rsp), %esi
	leaq	128(%rsp), %rdi
	call	linux_reference___bitmap_weight
	cmpl	%ebp, %eax
	jne	.L106
	movl	%r13d, %esi
	leaq	128(%rsp), %rdi
	call	reference_constant
	cmpl	%ebp, %eax
	jne	.L106
	leaq	8336(%rsp), %rdx
	movabsq	$-3750763034362895579, %rax
	leaq	(%rdx,%rbx), %rsi
	testq	%rbx, %rbx
	je	.L108
	.p2align 5
	.p2align 4
	.p2align 3
.L109:
	movzbl	(%rdx), %ecx
	addq	$1, %rdx
	movabsq	$1099511628211, %rbx
	xorq	%rcx, %rax
	imulq	%rbx, %rax
	cmpq	%rsi, %rdx
	jne	.L109
.L108:
	movq	8(%rsp), %rcx
	movq	%r15, %rdx
	movq	%rax, 40(%rsp)
	xorl	%r12d, %r12d
	movl	%r13d, (%rsp)
	subq	%rcx, %rdx
	leaq	(%r14,%rdx), %rbx
	movq	%rbx, 48(%rsp)
.L117:
	movl	$3, %edx
	movq	%r15, %rsi
	movq	%r14, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L153
	movq	%r15, %rdx
	movl	$165, %esi
	movq	%r14, %rdi
	movq	%r14, %r13
	call	memset
	testl	%r12d, %r12d
	je	.L111
	leaq	1(%r14), %rax
	cmpl	$1, %r12d
	cmove	48(%rsp), %rax
	movq	%rax, %r13
.L111:
	movl	20(%rsp), %edx
	testl	%edx, %edx
	jne	.L154
.L113:
	movq	24(%rsp), %rdi
	movq	%r15, %rdx
	movq	%r14, %rsi
	call	memcpy
	movl	$1, %edx
	movq	%r15, %rsi
	movq	%r14, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L155
	movq	%r13, 32(%rsp)
	xorl	%ebx, %ebx
.L114:
	movl	(%rsp), %edx
	movq	8(%rsp), %rsi
	movq	32(%rsp), %rdi
	call	*functions(,%rbx,8)
	cmpl	%ebp, %eax
	jne	.L115
	movq	24(%rsp), %rdi
	movq	%r15, %rdx
	movq	%r14, %rsi
	call	memcmp
	testl	%eax, %eax
	jne	.L115
	subq	$8, %rsp
	.cfi_def_cfa_offset 16616
	movl	%ebx, %ecx
	movl	%r12d, %edx
	movl	$.LC17, %edi
	pushq	48(%rsp)
	.cfi_def_cfa_offset 16624
	xorl	%eax, %eax
	pushq	%rbp
	.cfi_def_cfa_offset 16632
	pushq	%rbp
	.cfi_def_cfa_offset 16640
	movl	52(%rsp), %r9d
	movl	32(%rsp), %r8d
	movl	48(%rsp), %esi
	call	printf
	leaq	1(%rbx), %rax
	addq	$32, %rsp
	.cfi_def_cfa_offset 16608
	movl	$1, %ebx
	cmpq	$2, %rax
	jne	.L114
	addl	$1, %r12d
	cmpl	$3, %r12d
	jne	.L117
	addl	$1, 16(%rsp)
	movl	16(%rsp), %eax
	cmpl	$1414, %eax
	jne	.L118
	movq	56(%rsp), %rdi
	movq	64(%rsp), %r13
	movq	72(%rsp), %rbp
	call	fgetc
	addl	$1, %eax
	jne	.L120
	movq	56(%rsp), %rbx
	movq	%rbx, %rdi
	call	ferror
	testl	%eax, %eax
	jne	.L120
	movq	%rbx, %rdi
	call	fclose
	testl	%eax, %eax
	jne	.L120
	xorl	%eax, %eax
	movq	%rbp, 120(%rsp)
	xorl	%ebx, %ebx
	movq	%rax, 112(%rsp)
	movq	%r13, (%rsp)
.L121:
	movq	112(%rsp,%rbx,8), %r12
	xorl	%edx, %edx
	xorl	%esi, %esi
	movl	%ebx, %r13d
	movq	%r12, %rdi
	call	__bitmap_weight
	testl	%eax, %eax
	jne	.L122
	movq	24(%rsp), %rdi
	movq	%r15, %rdx
	movq	%r14, %rsi
	call	memcmp
	testl	%eax, %eax
	jne	.L122
	xorl	%edx, %edx
	movl	%ebx, %esi
	movl	$.LC20, %edi
	call	printf
	xorl	%edx, %edx
	xorl	%esi, %esi
	movq	%r12, %rdi
	call	bitmap_weight
	testl	%eax, %eax
	jne	.L122
	movq	24(%rsp), %rdi
	movq	%r15, %rdx
	movq	%r14, %rsi
	call	memcmp
	testl	%eax, %eax
	jne	.L122
	movl	$1, %edx
	movl	%r13d, %esi
	movl	$.LC20, %edi
	xorl	%eax, %eax
	call	printf
	leaq	1(%rbx), %rax
	movl	$1, %ebx
	cmpq	$2, %rax
	jne	.L121
	xorl	%esi, %esi
	xorl	%edi, %edi
	movq	(%rsp), %r13
	call	linux_reference___bitmap_weight
	testl	%eax, %eax
	jne	.L128
	xorl	%esi, %esi
	xorl	%edi, %edi
	call	reference_constant
	testl	%eax, %eax
	jne	.L128
	movl	$.LC22, %edi
	xorl	%eax, %eax
	call	printf
	movq	24(%rsp), %rdi
	call	free
	movq	%r13, %rsi
	movq	%rbp, %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L131
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	jne	.L131
	addq	$16552, %rsp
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
.L154:
	.cfi_restore_state
	movq	8(%rsp), %rdx
	leaq	8336(%rsp), %rsi
	movq	%r13, %rdi
	call	memcpy
	jmp	.L113
.L115:
	movl	$.LC16, %edi
	call	fail
.L155:
	movl	$.LC15, %edi
	call	fail
.L100:
	movl	$.LC11, %edi
	call	fail
.L106:
	movl	$.LC13, %edi
	call	fail
.L153:
	movl	$.LC14, %edi
	call	fail
.L99:
	movl	$.LC4, %edi
	call	fail
.L93:
	movl	$.LC6, %edi
	call	fail
.L149:
	movl	$.LC3, %edi
	call	fail
.L148:
	movl	$.LC1, %edi
	call	fail
.L131:
	movl	$.LC23, %edi
	call	fail
.L120:
	movl	$.LC18, %edi
	call	fail
.L128:
	movl	$.LC21, %edi
	call	fail
.L122:
	movl	$.LC19, %edi
	call	fail
.L152:
	movl	$.LC12, %edi
	call	fail
.L151:
	movl	$.LC9, %edi
	call	fail
.L150:
	movl	$.LC8, %edi
	call	fail
.L95:
	movl	$.LC7, %edi
	call	fail
	.cfi_endproc
.LFE40:
	.size	main, .-main
	.section	.rodata
	.align 16
	.type	functions, @object
	.size	functions, 16
functions:
	.quad	__bitmap_weight
	.quad	bitmap_weight
	.ident	"GCC: (Debian 14.2.0-19) 14.2.0"
	.section	.note.GNU-stack,"",@progbits
