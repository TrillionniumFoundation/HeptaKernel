	.file	"guarded.c"
	.text
	.section	.rodata.str1.8,"aMS",@progbits,1
	.align 8
.LC0:
	.string	"BITMAP_WEIGHT_PAIR_FAILURE %s\n"
	.text
	.p2align 4
	.type	fail, @function
fail:
.LFB36:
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
.LFE36:
	.size	fail, .-fail
	.section	.rodata.str1.1,"aMS",@progbits,1
.LC1:
	.string	"guard mapping"
.LC2:
	.string	"whole mapping snapshot"
	.text
	.p2align 4
	.type	make_guarded, @function
make_guarded:
.LFB42:
	.cfi_startproc
	pushq	%r14
	.cfi_def_cfa_offset 16
	.cfi_offset 14, -16
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	movl	$-1, %r8d
	pushq	%r13
	.cfi_def_cfa_offset 24
	.cfi_offset 13, -24
	movl	$34, %ecx
	pushq	%r12
	.cfi_def_cfa_offset 32
	.cfi_offset 12, -32
	leaq	8231(%rsi), %r12
	movq	%r12, %rax
	pushq	%rbp
	.cfi_def_cfa_offset 40
	.cfi_offset 6, -40
	movq	%rdi, %rbp
	xorl	%edi, %edi
	divq	%rsi
	pushq	%rbx
	.cfi_def_cfa_offset 48
	.cfi_offset 3, -48
	movq	%rsi, %rbx
	subq	%rdx, %r12
	xorl	%edx, %edx
	leaq	(%r12,%rsi,2), %r14
	movq	%r14, %rsi
	call	mmap
	cmpq	$-1, %rax
	je	.L8
	movq	%r12, %rdi
	addq	%rax, %rbx
	movq	%rax, %r13
	call	malloc
	testq	%rax, %rax
	je	.L9
	movq	%rax, 16(%rbp)
	movq	%rbp, %rax
	movq	%r13, 0(%rbp)
	movq	%rbx, 8(%rbp)
	movq	%r12, 24(%rbp)
	movq	%r14, 32(%rbp)
	popq	%rbx
	.cfi_remember_state
	.cfi_def_cfa_offset 40
	popq	%rbp
	.cfi_def_cfa_offset 32
	popq	%r12
	.cfi_def_cfa_offset 24
	popq	%r13
	.cfi_def_cfa_offset 16
	popq	%r14
	.cfi_def_cfa_offset 8
	ret
.L8:
	.cfi_restore_state
	movl	$.LC1, %edi
	call	fail
.L9:
	movl	$.LC2, %edi
	call	fail
	.cfi_endproc
.LFE42:
	.size	make_guarded, .-make_guarded
	.p2align 4
	.type	call_export, @function
call_export:
.LFB40:
	.cfi_startproc
	movl	%edi, %eax
	movq	%rsi, %rdi
	movq	%rdx, %rsi
	movq	%rcx, %rdx
	movq	%r8, %rcx
	movl	%r9d, %r8d
	cmpl	$2, %eax
	je	.L11
	cmpl	$3, %eax
	je	.L12
	subq	$8, %rsp
	.cfi_def_cfa_offset 16
	cmpl	$1, %eax
	je	.L13
	call	__bitmap_weight_and
	addq	$8, %rsp
	.cfi_def_cfa_offset 8
	movl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L12:
	jmp	bitmap_weight_andnot
	.p2align 4,,10
	.p2align 3
.L11:
	jmp	bitmap_weight_and
	.p2align 4,,10
	.p2align 3
.L13:
	.cfi_def_cfa_offset 16
	call	__bitmap_weight_andnot
	addq	$8, %rsp
	.cfi_def_cfa_offset 8
	movl	%eax, %eax
	ret
	.cfi_endproc
.LFE40:
	.size	call_export, .-call_export
	.section	.rodata.str1.1
.LC3:
	.string	"pre-fork output flush"
.LC4:
	.string	"bounded trap-control fork"
	.section	.rodata.str1.8
	.align 8
.LC5:
	.string	"short view must take checked HIA UD2, not return or SIGSEGV"
	.section	.rodata.str1.1
.LC6:
	.string	"SHORT,%u,%u,%u,%u,%u,SIGILL\n"
	.text
	.p2align 4
	.type	expect_short_trap, @function
expect_short_trap:
.LFB47:
	.cfi_startproc
	pushq	%r15
	.cfi_def_cfa_offset 16
	.cfi_offset 15, -16
	movl	%r8d, %r15d
	pushq	%r14
	.cfi_def_cfa_offset 24
	.cfi_offset 14, -24
	movl	%edx, %r14d
	pushq	%r13
	.cfi_def_cfa_offset 32
	.cfi_offset 13, -32
	movl	%ecx, %r13d
	pushq	%r12
	.cfi_def_cfa_offset 40
	.cfi_offset 12, -40
	movl	%esi, %r12d
	pushq	%rbp
	.cfi_def_cfa_offset 48
	.cfi_offset 6, -48
	movq	%r9, %rbp
	pushq	%rbx
	.cfi_def_cfa_offset 56
	.cfi_offset 3, -56
	subq	$40, %rsp
	.cfi_def_cfa_offset 96
	movl	%edi, 12(%rsp)
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	jne	.L28
	call	fork
	movl	%eax, %ebx
	testl	%eax, %eax
	js	.L29
	je	.L30
	movl	$0, 28(%rsp)
	leaq	28(%rsp), %rbp
	jmp	.L23
	.p2align 4,,10
	.p2align 3
.L31:
	call	__errno_location
	cmpl	$4, (%rax)
	jne	.L24
.L23:
	xorl	%edx, %edx
	movq	%rbp, %rsi
	movl	%ebx, %edi
	call	waitpid
	testl	%eax, %eax
	js	.L31
	cmpl	%eax, %ebx
	jne	.L24
	movl	28(%rsp), %eax
	movl	%eax, %edx
	andl	$127, %edx
	addl	$1, %edx
	cmpb	$1, %dl
	jle	.L24
	andl	$127, %eax
	cmpl	$4, %eax
	jne	.L24
	movl	12(%rsp), %esi
	movl	%r15d, %r9d
	movl	%r13d, %r8d
	movl	%r14d, %ecx
	movl	%r12d, %edx
	movl	$.LC6, %edi
	xorl	%eax, %eax
	call	printf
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
.L24:
	.cfi_restore_state
	movl	$.LC5, %edi
	call	fail
.L30:
	movq	112(%rsp), %r8
	movq	104(%rsp), %rcx
	movl	%r13d, %edi
	movl	%r12d, %r9d
	movq	96(%rsp), %rdx
	movq	%rbp, %rsi
	call	call_export
	movl	$97, %edi
	call	_exit
.L29:
	movl	$.LC4, %edi
	call	fail
.L28:
	movl	$.LC3, %edi
	call	fail
	.cfi_endproc
.LFE47:
	.size	expect_short_trap, .-expect_short_trap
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
	.globl	linux_reference___bitmap_weight_and
	.type	linux_reference___bitmap_weight_and, @function
linux_reference___bitmap_weight_and:
.LFB32:
	.cfi_startproc
	pushq	%r12
	.cfi_def_cfa_offset 16
	.cfi_offset 12, -16
	movq	%rdi, %r9
	movq	%rsi, %r8
	movl	%edx, %ecx
	pushq	%rbp
	.cfi_def_cfa_offset 24
	.cfi_offset 6, -24
	movl	%edx, %ebp
	shrl	$6, %ebp
	pushq	%rbx
	.cfi_def_cfa_offset 32
	.cfi_offset 3, -32
	je	.L40
	movl	%ebp, %r10d
	xorl	%edx, %edx
	xorl	%esi, %esi
	movabsq	$6148914691236517205, %rbx
	movabsq	$3689348814741910323, %rdi
	salq	$3, %r10
	movabsq	$1085102592571150095, %r11
	.p2align 4
	.p2align 3
.L38:
	movq	(%r9,%rdx), %rax
	andq	(%r8,%rdx), %rax
	addq	$8, %rdx
	movq	%rax, %r12
	shrq	%r12
	andq	%rbx, %r12
	subq	%r12, %rax
	movq	%rax, %r12
	shrq	$2, %rax
	andq	%rdi, %rax
	andq	%rdi, %r12
	addq	%rax, %r12
	movq	%r12, %rax
	shrq	$4, %rax
	addq	%r12, %rax
	andq	%r11, %rax
	movq	%rax, %r12
	shrq	$8, %r12
	addq	%r12, %rax
	movq	%rax, %r12
	shrq	$16, %r12
	addq	%r12, %rax
	movq	%rax, %r12
	shrq	$32, %r12
	addq	%r12, %rax
	movzbl	%al, %eax
	addl	%eax, %esi
	cmpq	%r10, %rdx
	jne	.L38
.L37:
	testb	$63, %cl
	je	.L36
	movl	%ebp, %ebp
	negl	%ecx
	movq	$-1, %rdx
	shrq	%cl, %rdx
	movq	(%r9,%rbp,8), %rax
	andq	(%r8,%rbp,8), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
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
.L36:
	popq	%rbx
	.cfi_remember_state
	.cfi_def_cfa_offset 24
	movl	%esi, %eax
	popq	%rbp
	.cfi_def_cfa_offset 16
	popq	%r12
	.cfi_def_cfa_offset 8
	ret
	.p2align 4,,10
	.p2align 3
.L40:
	.cfi_restore_state
	xorl	%esi, %esi
	jmp	.L37
	.cfi_endproc
.LFE32:
	.size	linux_reference___bitmap_weight_and, .-linux_reference___bitmap_weight_and
	.p2align 4
	.globl	linux_reference___bitmap_weight_andnot
	.type	linux_reference___bitmap_weight_andnot, @function
linux_reference___bitmap_weight_andnot:
.LFB33:
	.cfi_startproc
	pushq	%r12
	.cfi_def_cfa_offset 16
	.cfi_offset 12, -16
	movq	%rdi, %r9
	movq	%rsi, %r8
	movl	%edx, %ecx
	pushq	%rbp
	.cfi_def_cfa_offset 24
	.cfi_offset 6, -24
	movl	%edx, %ebp
	shrl	$6, %ebp
	pushq	%rbx
	.cfi_def_cfa_offset 32
	.cfi_offset 3, -32
	je	.L50
	movl	%ebp, %r10d
	xorl	%edx, %edx
	xorl	%esi, %esi
	movabsq	$6148914691236517205, %rbx
	movabsq	$3689348814741910323, %rdi
	salq	$3, %r10
	movabsq	$1085102592571150095, %r11
	.p2align 4
	.p2align 3
.L48:
	movq	(%r8,%rdx), %rax
	notq	%rax
	andq	(%r9,%rdx), %rax
	addq	$8, %rdx
	movq	%rax, %r12
	shrq	%r12
	andq	%rbx, %r12
	subq	%r12, %rax
	movq	%rax, %r12
	shrq	$2, %rax
	andq	%rdi, %rax
	andq	%rdi, %r12
	addq	%rax, %r12
	movq	%r12, %rax
	shrq	$4, %rax
	addq	%r12, %rax
	andq	%r11, %rax
	movq	%rax, %r12
	shrq	$8, %r12
	addq	%r12, %rax
	movq	%rax, %r12
	shrq	$16, %r12
	addq	%r12, %rax
	movq	%rax, %r12
	shrq	$32, %r12
	addq	%r12, %rax
	movzbl	%al, %eax
	addl	%eax, %esi
	cmpq	%r10, %rdx
	jne	.L48
.L47:
	testb	$63, %cl
	je	.L46
	movl	%ebp, %ebp
	negl	%ecx
	movq	$-1, %rax
	movq	(%r8,%rbp,8), %rdx
	shrq	%cl, %rax
	andq	(%r9,%rbp,8), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rdx
	andq	%rdx, %rax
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
.L46:
	popq	%rbx
	.cfi_remember_state
	.cfi_def_cfa_offset 24
	movl	%esi, %eax
	popq	%rbp
	.cfi_def_cfa_offset 16
	popq	%r12
	.cfi_def_cfa_offset 8
	ret
	.p2align 4,,10
	.p2align 3
.L50:
	.cfi_restore_state
	xorl	%esi, %esi
	jmp	.L47
	.cfi_endproc
.LFE33:
	.size	linux_reference___bitmap_weight_andnot, .-linux_reference___bitmap_weight_andnot
	.p2align 4
	.type	reference_constant, @function
reference_constant:
.LFB41:
	.cfi_startproc
	testl	%ecx, %ecx
	jne	.L57
	cmpl	$64, %edx
	ja	.L58
	movl	%edx, %edx
	jmp	*.L60(,%rdx,8)
	.section	.rodata
	.align 8
	.align 4
.L60:
	.quad	.L124
	.quad	.L123
	.quad	.L122
	.quad	.L121
	.quad	.L120
	.quad	.L119
	.quad	.L118
	.quad	.L117
	.quad	.L116
	.quad	.L115
	.quad	.L114
	.quad	.L113
	.quad	.L112
	.quad	.L111
	.quad	.L110
	.quad	.L109
	.quad	.L108
	.quad	.L107
	.quad	.L106
	.quad	.L105
	.quad	.L104
	.quad	.L103
	.quad	.L102
	.quad	.L101
	.quad	.L100
	.quad	.L99
	.quad	.L98
	.quad	.L97
	.quad	.L96
	.quad	.L95
	.quad	.L94
	.quad	.L93
	.quad	.L92
	.quad	.L91
	.quad	.L90
	.quad	.L89
	.quad	.L88
	.quad	.L87
	.quad	.L86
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
	.quad	.L59
	.text
	.p2align 4,,10
	.p2align 3
.L57:
	cmpl	$64, %edx
	ja	.L126
	movl	%edx, %edx
	jmp	*.L128(,%rdx,8)
	.section	.rodata
	.align 8
	.align 4
.L128:
	.quad	.L192
	.quad	.L191
	.quad	.L190
	.quad	.L189
	.quad	.L188
	.quad	.L187
	.quad	.L186
	.quad	.L185
	.quad	.L184
	.quad	.L183
	.quad	.L182
	.quad	.L181
	.quad	.L180
	.quad	.L179
	.quad	.L178
	.quad	.L177
	.quad	.L176
	.quad	.L175
	.quad	.L174
	.quad	.L173
	.quad	.L172
	.quad	.L171
	.quad	.L170
	.quad	.L169
	.quad	.L168
	.quad	.L167
	.quad	.L166
	.quad	.L165
	.quad	.L164
	.quad	.L163
	.quad	.L162
	.quad	.L161
	.quad	.L160
	.quad	.L159
	.quad	.L158
	.quad	.L157
	.quad	.L156
	.quad	.L155
	.quad	.L154
	.quad	.L153
	.quad	.L152
	.quad	.L151
	.quad	.L150
	.quad	.L149
	.quad	.L148
	.quad	.L147
	.quad	.L146
	.quad	.L145
	.quad	.L144
	.quad	.L143
	.quad	.L142
	.quad	.L141
	.quad	.L140
	.quad	.L139
	.quad	.L138
	.quad	.L137
	.quad	.L136
	.quad	.L135
	.quad	.L134
	.quad	.L133
	.quad	.L132
	.quad	.L131
	.quad	.L130
	.quad	.L129
	.quad	.L127
	.text
.L129:
	movabsq	$6148914691236517205, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	btrq	$63, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L130:
	movabsq	$4611686018427387903, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L131:
	movabsq	$2305843009213693951, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L132:
	movabsq	$1152921504606846975, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L133:
	movabsq	$576460752303423487, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L134:
	movabsq	$288230376151711743, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L135:
	movabsq	$144115188075855871, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L136:
	movabsq	$72057594037927935, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L137:
	movabsq	$36028797018963967, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L138:
	movabsq	$18014398509481983, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L139:
	movabsq	$9007199254740991, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L140:
	movabsq	$4503599627370495, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L141:
	movabsq	$2251799813685247, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L142:
	movabsq	$1125899906842623, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L143:
	movabsq	$562949953421311, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L144:
	movabsq	$281474976710655, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L145:
	movabsq	$140737488355327, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L146:
	movabsq	$70368744177663, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L147:
	movabsq	$35184372088831, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L148:
	movabsq	$17592186044415, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L149:
	movabsq	$8796093022207, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L150:
	movabsq	$4398046511103, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L151:
	movabsq	$2199023255551, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L152:
	movabsq	$1099511627775, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L153:
	movabsq	$549755813887, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L154:
	movabsq	$274877906943, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L155:
	movabsq	$137438953471, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L156:
	movabsq	$68719476735, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L157:
	movabsq	$34359738367, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L158:
	movabsq	$17179869183, %rdx
	movq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L159:
	movabsq	$8589934591, %rdx
	movq	(%rsi), %rax
	movabsq	$3689348814741910323, %rcx
	notq	%rax
	andq	(%rdi), %rax
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1431655765, %edx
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
.L160:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andl	(%rdi), %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1431655765, %edx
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
.L161:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$2147483647, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$357913941, %edx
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
.L162:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$1073741823, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$357913941, %edx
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
.L163:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$536870911, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$89478485, %edx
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
.L164:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$268435455, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$89478485, %edx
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
.L165:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$134217727, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$22369621, %edx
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
.L166:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$67108863, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$22369621, %edx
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
.L167:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$33554431, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5592405, %edx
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
.L168:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$16777215, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5592405, %edx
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
.L169:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$8388607, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1398101, %edx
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
.L170:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$4194303, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1398101, %edx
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
.L171:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$2097151, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$349525, %edx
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
.L172:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$1048575, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$349525, %edx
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
.L173:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$524287, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$87381, %edx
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
.L174:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$262143, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$87381, %edx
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
.L175:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$131071, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21845, %edx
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
.L176:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	movzwl	%ax, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21845, %edx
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
.L177:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$32767, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5461, %edx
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
.L178:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$16383, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5461, %edx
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
.L179:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$8191, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1365, %edx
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
.L180:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$4095, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1365, %edx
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
.L181:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$2047, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$341, %edx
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
.L182:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$1023, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$341, %edx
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
.L183:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$511, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$85, %edx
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
.L184:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	movzbl	%al, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$85, %edx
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
.L185:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$127, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21, %edx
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
.L186:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$63, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21, %edx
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
.L187:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$31, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5, %edx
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
.L188:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$15, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5, %edx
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
.L189:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$7, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1, %edx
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
.L190:
	movabsq	$3689348814741910323, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$3, %eax
	movq	%rax, %rdx
	shrq	%rdx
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
.L191:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	andl	$1, %eax
	ret
.L192:
	xorl	%edx, %edx
	call	linux_reference___bitmap_weight_andnot
	movl	%eax, %eax
	ret
.L127:
	movabsq	$6148914691236517205, %rcx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L61:
	movabsq	$6148914691236517205, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	btrq	$63, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L62:
	movabsq	$4611686018427387903, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L63:
	movabsq	$2305843009213693951, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L64:
	movabsq	$1152921504606846975, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L65:
	movabsq	$576460752303423487, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L66:
	movabsq	$288230376151711743, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L67:
	movabsq	$144115188075855871, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L68:
	movabsq	$72057594037927935, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L69:
	movabsq	$36028797018963967, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L70:
	movabsq	$18014398509481983, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L71:
	movabsq	$9007199254740991, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L72:
	movabsq	$4503599627370495, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L73:
	movabsq	$2251799813685247, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L74:
	movabsq	$1125899906842623, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L75:
	movabsq	$562949953421311, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L76:
	movabsq	$281474976710655, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L77:
	movabsq	$140737488355327, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L78:
	movabsq	$70368744177663, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L79:
	movabsq	$35184372088831, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L80:
	movabsq	$17592186044415, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L81:
	movabsq	$8796093022207, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L82:
	movabsq	$4398046511103, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L83:
	movabsq	$2199023255551, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L84:
	movabsq	$1099511627775, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L85:
	movabsq	$549755813887, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L86:
	movabsq	$274877906943, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L87:
	movabsq	$137438953471, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L88:
	movabsq	$68719476735, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L89:
	movabsq	$34359738367, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L90:
	movabsq	$17179869183, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$6148914691236517205, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L91:
	movabsq	$8589934591, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movabsq	$3689348814741910323, %rcx
	andq	%rdx, %rax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1431655765, %edx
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
.L92:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andl	(%rsi), %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1431655765, %edx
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
.L93:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$2147483647, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$357913941, %edx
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
.L94:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$1073741823, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$357913941, %edx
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
.L95:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$536870911, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$89478485, %edx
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
.L96:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$268435455, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$89478485, %edx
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
.L97:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$134217727, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$22369621, %edx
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
.L98:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$67108863, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$22369621, %edx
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
.L99:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$33554431, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5592405, %edx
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
.L100:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$16777215, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5592405, %edx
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
.L101:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$8388607, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1398101, %edx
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
.L102:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$4194303, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1398101, %edx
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
.L103:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$2097151, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$349525, %edx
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
.L104:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$1048575, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$349525, %edx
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
.L105:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$524287, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$87381, %edx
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
.L106:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$262143, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$87381, %edx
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
.L107:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$131071, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21845, %edx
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
.L108:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movzwl	%ax, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21845, %edx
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
.L109:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$32767, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5461, %edx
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
.L110:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$16383, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5461, %edx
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
.L111:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$8191, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1365, %edx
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
.L112:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$4095, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1365, %edx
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
.L113:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$2047, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$341, %edx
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
.L114:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$1023, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$341, %edx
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
.L115:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$511, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$85, %edx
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
.L116:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movzbl	%al, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$85, %edx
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
.L117:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$127, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21, %edx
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
.L118:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$63, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$21, %edx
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
.L119:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$31, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5, %edx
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
.L120:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$15, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$5, %edx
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
.L121:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$7, %eax
	movq	%rax, %rdx
	shrq	%rdx
	andl	$1, %edx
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
.L122:
	movabsq	$3689348814741910323, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$3, %eax
	movq	%rax, %rdx
	shrq	%rdx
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
.L123:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$1, %eax
	ret
.L124:
	xorl	%edx, %edx
	call	linux_reference___bitmap_weight_and
	movl	%eax, %eax
	ret
.L59:
	movabsq	$6148914691236517205, %rcx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	movq	%rax, %rdx
	shrq	%rdx
	andq	%rcx, %rdx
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
.L126:
	call	linux_reference___bitmap_weight_andnot
	movl	%eax, %eax
	ret
.L58:
	call	linux_reference___bitmap_weight_and
	movl	%eax, %eax
	ret
	.cfi_endproc
.LFE41:
	.size	reference_constant, .-reference_constant
	.section	.rodata.str1.1
.LC7:
	.string	"one fixed fixture path"
.LC8:
	.string	"rb"
.LC9:
	.string	"fixture open"
.LC10:
	.string	"incomplete fixed fixture"
.LC11:
	.string	"BWPAIR01"
.LC12:
	.string	"fixed fixture header"
.LC13:
	.string	"page geometry"
	.section	.rodata.str1.8
	.align 8
.LC14:
	.string	"BITMAP_WEIGHT_PAIR_GUARDED_V1\n"
	.align 8
.LC16:
	.string	"fixed row fields and independent extents"
	.section	.rodata.str1.1
.LC17:
	.string	"independent valid-bit count"
	.section	.rodata.str1.8
	.align 8
.LC18:
	.string	"fixed alias byte compatibility"
	.align 8
.LC19:
	.string	"original generic/public/dynamic/constant Linux references"
	.section	.rodata.str1.1
.LC20:
	.string	"writable placement"
.LC21:
	.string	"bounded mapping extent"
.LC22:
	.string	"exact placed payloads"
.LC23:
	.string	"read-only placement"
	.section	.rodata.str1.8
	.align 8
.LC24:
	.string	"HIA unsigned generic/public result"
	.align 8
.LC25:
	.string	"all accessible bytes unchanged"
	.align 8
.LC26:
	.string	"ROW,%u,%u,%u,%u,%lu,%lu,%u,%u,%lu,%lu,%lu,%lu,%016lx,%016lx\n"
	.section	.rodata.str1.1
.LC27:
	.string	"complete fixture EOF"
	.section	.rodata.str1.8
	.align 8
.LC28:
	.string	"zero length no-read on both pointers"
	.section	.rodata.str1.1
.LC29:
	.string	"ZERO,%u,%lu,%lu,%lu,%lu\n"
	.section	.rodata.str1.8
	.align 8
.LC30:
	.string	"original zero-length references"
	.align 8
.LC32:
	.string	"all returned and trapped entries counted separately"
	.section	.rodata.str1.1
.LC33:
	.string	"DONE,1680,3,4,16,32,%lu,%lu\n"
.LC34:
	.string	"final release"
	.section	.text.startup,"ax",@progbits
	.p2align 4
	.globl	main
	.type	main, @function
main:
.LFB48:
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
	subq	$33256, %rsp
	.cfi_def_cfa_offset 33312
	cmpl	$2, %edi
	jne	.L292
	movq	8(%rsi), %rdi
	movl	$.LC8, %esi
	call	fopen
	movq	%rax, 120(%rsp)
	testq	%rax, %rax
	je	.L293
	movq	120(%rsp), %rcx
	movl	$16, %edx
	movl	$1, %esi
	leaq	224(%rsp), %rbx
	movq	%rbx, %rdi
	call	fread
	cmpq	$16, %rax
	jne	.L201
	movl	$8, %edx
	movl	$.LC11, %esi
	movq	%rbx, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L197
	cmpl	$1680, 232(%rsp)
	jne	.L197
	cmpl	$8200, 236(%rsp)
	jne	.L197
	movl	$30, %edi
	call	sysconf
	movq	%rax, %rbx
	testq	%rax, %rax
	jle	.L199
	testb	$7, %al
	jne	.L199
	movq	%rax, %rsi
	leaq	320(%rsp), %rdi
	call	make_guarded
	movq	320(%rsp), %rax
	movq	328(%rsp), %rbp
	leaq	368(%rsp), %rdi
	movq	%rbx, %rsi
	movq	344(%rsp), %r15
	movq	%rax, 152(%rsp)
	movq	336(%rsp), %rax
	movq	%rbp, 168(%rsp)
	movq	%rax, 32(%rsp)
	call	make_guarded
	movq	368(%rsp), %rax
	movl	$.LC14, %edi
	movq	%rax, 160(%rsp)
	movq	376(%rsp), %rax
	movq	%rax, 72(%rsp)
	movq	384(%rsp), %rax
	movq	%rax, 96(%rsp)
	movq	392(%rsp), %rax
	movq	%rax, 56(%rsp)
	xorl	%eax, %eax
	call	printf
	movl	$0, 68(%rsp)
	movq	$0, 80(%rsp)
	.p2align 4
	.p2align 3
.L240:
	movq	120(%rsp), %rcx
	movl	$32, %edx
	movl	$1, %esi
	leaq	256(%rsp), %rdi
	call	fread
	cmpq	$32, %rax
	jne	.L201
	movl	264(%rsp), %eax
	movl	$2863311531, %ecx
	movl	260(%rsp), %edx
	movl	256(%rsp), %edi
	movl	268(%rsp), %r14d
	movl	%eax, 8(%rsp)
	movl	272(%rsp), %eax
	movq	%rdx, %rbx
	addq	$63, %rdx
	movq	280(%rsp), %xmm0
	shrq	$6, %rdx
	movl	280(%rsp), %r12d
	movl	%eax, 24(%rsp)
	movl	276(%rsp), %eax
	salq	$3, %rdx
	pshufd	$0xe5, %xmm0, %xmm1
	movd	%xmm0, 92(%rsp)
	movl	284(%rsp), %r13d
	movl	%eax, 16(%rsp)
	movl	68(%rsp), %eax
	movd	%xmm1, 88(%rsp)
	movq	%xmm0, 184(%rsp)
	imulq	%rax, %rcx
	shrq	$35, %rcx
	leal	(%rcx,%rcx,2), %esi
	movl	%eax, %ecx
	sall	$2, %esi
	subl	%esi, %ecx
	movl	$1, %esi
	cmpl	$10, %ecx
	je	.L202
	xorl	%esi, %esi
	cmpl	$11, %ecx
	sete	%sil
	addl	%esi, %esi
.L202:
	movq	.LC15(%rip), %rcx
	movl	$7, 200(%rsp)
	movq	%rcx, 192(%rsp)
	movabsq	$12884901888, %rcx
	movq	%rcx, 240(%rsp)
	movabsq	$47244640256, %rcx
	movq	%rcx, 248(%rsp)
	movl	68(%rsp), %ecx
	cmpl	%ecx, %edi
	jne	.L203
	cmpl	$65537, %ebx
	ja	.L203
	movl	8(%rsp), %edi
	movq	%rdi, 40(%rsp)
	cmpq	%rdx, %rdi
	jne	.L203
	cmpl	%r14d, %esi
	jne	.L203
	movl	$2863311531, %esi
	imulq	%rsi, %rax
	movl	24(%rsp), %esi
	shrq	$33, %rax
	leal	(%rax,%rax,2), %edx
	movl	%ecx, %eax
	subl	%edx, %eax
	cmpl	%esi, 192(%rsp,%rax,4)
	jne	.L203
	movl	%ecx, %eax
	movl	16(%rsp), %esi
	andl	$3, %eax
	cmpl	%esi, 240(%rsp,%rax,4)
	jne	.L203
	cmpl	%r12d, %r13d
	movl	%r12d, %eax
	cmovnb	%r13d, %eax
	cmpl	%eax, %ebx
	jb	.L203
	movq	120(%rsp), %rcx
	movq	40(%rsp), %rdx
	movl	$1, %esi
	leaq	416(%rsp), %rax
	movq	%rax, %rdi
	call	fread
	movq	40(%rsp), %rdi
	cmpq	%rax, %rdi
	jne	.L201
	leaq	8624(%rsp), %rax
	movq	120(%rsp), %rcx
	movq	%rdi, %rdx
	movl	$1, %esi
	movq	%rax, %rdi
	call	fread
	cmpq	%rax, 40(%rsp)
	jne	.L201
	xorl	%r8d, %r8d
	xorl	%edi, %edi
	testl	%ebx, %ebx
	je	.L206
	xorl	%edx, %edx
	.p2align 6
	.p2align 4
	.p2align 3
.L207:
	movl	%edx, %eax
	movl	%edx, %ecx
	addl	$1, %edx
	shrl	$3, %eax
	andl	$7, %ecx
	movzbl	416(%rsp,%rax), %esi
	movzbl	8624(%rsp,%rax), %eax
	sarl	%cl, %esi
	sarl	%cl, %eax
	movl	%esi, %ecx
	andl	%eax, %ecx
	notl	%eax
	andl	%esi, %eax
	andl	$1, %ecx
	andl	$1, %eax
	addl	%ecx, %r8d
	addl	%eax, %edi
	cmpl	%ebx, %edx
	jne	.L207
.L206:
	cmpl	%r12d, %r8d
	setne	%dl
	cmpl	%r13d, %edi
	setne	%al
	orb	%al, %dl
	movb	%dl, 104(%rsp)
	jne	.L294
	cmpl	$1, %r14d
	je	.L295
	movl	8(%rsp), %esi
	cmpl	$2, %r14d
	sete	%al
	testl	%esi, %esi
	setne	%dl
	andb	%al, %dl
	movb	%dl, 104(%rsp)
	je	.L264
	leal	-1(%rsi), %edx
	leaq	417(%rsp), %rdi
	leaq	8624(%rsp), %rsi
	call	memcmp
	testl	%eax, %eax
	jne	.L210
.L211:
	leaq	16832(%rsp), %r12
	leaq	25040(%rsp), %r13
	movl	$8200, %edx
	xorl	%esi, %esi
	movq	%r12, %rdi
	call	memset
	movl	$8200, %edx
	xorl	%esi, %esi
	movq	%r13, %rdi
	call	memset
	movq	40(%rsp), %rdx
	leaq	416(%rsp), %rsi
	movq	%r12, %rdi
	call	memcpy
	movq	40(%rsp), %rdx
	leaq	8624(%rsp), %rsi
	movq	%r13, %rdi
	call	memcpy
	movq	%r12, %rdi
	movl	%ebx, %edx
	movq	%r13, %rsi
	movl	%ebx, 180(%rsp)
	call	linux_reference___bitmap_weight_and
	movl	92(%rsp), %edi
	cmpl	%edi, %eax
	jne	.L212
	movq	%r13, %rsi
	movl	%ebx, %edx
	movq	%r12, %rdi
	call	linux_reference___bitmap_weight_andnot
	movl	88(%rsp), %esi
	cmpl	%esi, %eax
	jne	.L212
	movl	180(%rsp), %edx
	movq	%r13, %rsi
	movq	%r12, %rdi
	call	linux_reference___bitmap_weight_and
	movl	92(%rsp), %r11d
	movq	%r11, 48(%rsp)
	cmpl	%r11d, %eax
	jne	.L212
	movl	180(%rsp), %edx
	movq	%r12, %rdi
	movq	%r13, %rsi
	call	linux_reference___bitmap_weight_andnot
	movl	88(%rsp), %edi
	movq	%rdi, 112(%rsp)
	cmpl	%edi, %eax
	jne	.L212
	xorl	%ecx, %ecx
	movl	%ebx, %edx
	movq	%r13, %rsi
	movq	%r12, %rdi
	call	reference_constant
	cmpq	%rax, 48(%rsp)
	jne	.L212
	movl	$1, %ecx
	movl	%ebx, %edx
	movq	%r13, %rsi
	movq	%r12, %rdi
	call	reference_constant
	cmpq	%rax, 112(%rsp)
	jne	.L212
	movq	40(%rsp), %rcx
	leaq	416(%rsp), %rax
	movabsq	$1099511628211, %rsi
	movq	%rax, %rdx
	leaq	(%rax,%rcx), %rdi
	movabsq	$-3750763034362895579, %rax
	testq	%rcx, %rcx
	je	.L296
	.p2align 5
	.p2align 4
	.p2align 3
.L215:
	movzbl	(%rdx), %ecx
	addq	$1, %rdx
	xorq	%rcx, %rax
	imulq	%rsi, %rax
	cmpq	%rdi, %rdx
	jne	.L215
	movq	40(%rsp), %rdi
	leaq	8624(%rsp), %rcx
	movabsq	$-3750763034362895579, %rdx
	leaq	(%rcx,%rdi), %r8
	movabsq	$1099511628211, %rdi
	.p2align 5
	.p2align 4
	.p2align 3
.L216:
	movzbl	(%rcx), %esi
	addq	$1, %rcx
	xorq	%rsi, %rdx
	imulq	%rdi, %rdx
	cmpq	%rcx, %r8
	jne	.L216
.L214:
	movl	24(%rsp), %edi
	movl	8(%rsp), %esi
	movl	$0, 48(%rsp)
	movzbl	104(%rsp), %r9d
	movq	%rax, 112(%rsp)
	leal	(%rdi,%rsi), %ecx
	movl	16(%rsp), %edi
	movq	%rdx, 104(%rsp)
	movq	%rcx, 8(%rsp)
	addl	%edi, %esi
	movl	%ebx, 24(%rsp)
	movl	%esi, %esi
	movq	%r9, 136(%rsp)
	leaq	(%rsi,%r9), %r8
	movq	%rsi, 16(%rsp)
	cmpq	%rcx, %r8
	cmovb	%rcx, %r8
	leaq	1(%r8), %rdi
	movq	%r8, 144(%rsp)
	movq	%rdi, 128(%rsp)
.L239:
	movl	$3, %edx
	movq	%r15, %rsi
	movq	%rbp, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L219
	movq	%r15, %rdx
	movl	$165, %esi
	movq	%rbp, %rdi
	call	memset
	testl	%r14d, %r14d
	jne	.L218
	movq	56(%rsp), %r12
	movq	72(%rsp), %rbx
	movl	$3, %edx
	movq	%r12, %rsi
	movq	%rbx, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L219
	movq	%r12, %rdx
	movl	$165, %esi
	movq	%rbx, %rdi
	call	memset
	movq	8(%rsp), %rax
	addq	$1, %rax
	cmpq	%rax, %r15
	jb	.L223
	movl	48(%rsp), %ebx
	testl	%ebx, %ebx
	je	.L221
	movq	16(%rsp), %rax
	addq	$3, %rax
	cmpl	$1, %ebx
	je	.L297
	leaq	1(%rbp), %rbx
	cmpq	%rax, 56(%rsp)
	jb	.L223
	movq	72(%rsp), %rax
	leaq	3(%rax), %r12
.L224:
	movq	40(%rsp), %r13
	leaq	416(%rsp), %rsi
	movq	%rbx, %rdi
	movq	%r13, %rdx
	call	memcpy
	movq	%r13, %rdx
	leaq	8624(%rsp), %rsi
	movq	%r12, %rdi
	call	memcpy
	movq	%r13, %rdx
	leaq	416(%rsp), %rsi
	movq	%rbx, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L228
	movq	%r13, %rdx
	leaq	8624(%rsp), %rsi
	movq	%r12, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L228
	movq	32(%rsp), %rdi
	movq	%r15, %rdx
	movq	%rbp, %rsi
	call	memcpy
	movl	$1, %edx
	movq	%r15, %rsi
	movq	%rbp, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L232
	testl	%r14d, %r14d
	je	.L298
.L231:
	xorl	%eax, %eax
	movq	%rbp, %r13
	movq	%rax, %rbp
.L237:
	movq	8(%rsp), %rdx
	movl	24(%rsp), %r9d
	movl	%ebp, %edi
	movq	%r12, %rcx
	movq	16(%rsp), %r8
	movq	%rbx, %rsi
	call	call_export
	movq	%rbp, %rdx
	andl	$1, %edx
	movq	%rax, 288(%rsp,%rbp,8)
	movl	184(%rsp,%rdx,4), %edx
	cmpq	%rdx, %rax
	jne	.L299
	movq	32(%rsp), %rdi
	movq	%r15, %rdx
	movq	%r13, %rsi
	call	memcmp
	testl	%eax, %eax
	jne	.L236
	testl	%r14d, %r14d
	je	.L300
.L235:
	leaq	1(%rbp), %rax
	cmpq	$3, %rbp
	je	.L301
	movq	%rax, %rbp
	jmp	.L237
	.p2align 4,,10
	.p2align 3
.L300:
	movq	56(%rsp), %rdx
	movq	72(%rsp), %rsi
	movq	96(%rsp), %rdi
	call	memcmp
	testl	%eax, %eax
	je	.L235
.L236:
	movl	$.LC25, %edi
	call	fail
	.p2align 4,,10
	.p2align 3
.L301:
	movq	%rbp, %rax
	movq	%r13, %rbp
	subq	$8, %rsp
	.cfi_def_cfa_offset 33320
	movl	%r14d, %ecx
	movq	%rax, %r13
	movq	88(%rsp), %rax
	movl	$.LC26, %edi
	leaq	1(%rax,%r13), %rax
	movq	%rax, 88(%rsp)
	pushq	112(%rsp)
	.cfi_def_cfa_offset 33328
	pushq	128(%rsp)
	.cfi_def_cfa_offset 33336
	pushq	336(%rsp)
	.cfi_def_cfa_offset 33344
	pushq	336(%rsp)
	.cfi_def_cfa_offset 33352
	pushq	336(%rsp)
	.cfi_def_cfa_offset 33360
	pushq	336(%rsp)
	.cfi_def_cfa_offset 33368
	movl	144(%rsp), %eax
	pushq	%rax
	.cfi_def_cfa_offset 33376
	movl	156(%rsp), %eax
	pushq	%rax
	.cfi_def_cfa_offset 33384
	xorl	%eax, %eax
	pushq	88(%rsp)
	.cfi_def_cfa_offset 33392
	movq	88(%rsp), %r9
	movl	104(%rsp), %r8d
	movl	128(%rsp), %ebx
	movl	148(%rsp), %esi
	movl	%ebx, %edx
	call	printf
	movl	%ebx, %eax
	addl	$1, %eax
	movl	%eax, 128(%rsp)
	addq	$80, %rsp
	.cfi_def_cfa_offset 33312
	cmpl	$3, %eax
	jne	.L239
	addl	$1, 68(%rsp)
	movl	68(%rsp), %eax
	cmpl	$1680, %eax
	jne	.L240
	movq	120(%rsp), %rdi
	call	fgetc
	addl	$1, %eax
	jne	.L242
	movq	120(%rsp), %rbx
	movq	%rbx, %rdi
	call	ferror
	testl	%eax, %eax
	jne	.L242
	movq	%rbx, %rdi
	call	fclose
	testl	%eax, %eax
	jne	.L242
	xorl	%r14d, %r14d
	xorl	%r12d, %r12d
.L247:
	movq	152(%rsp), %r13
	testb	$2, %r14b
	movq	160(%rsp), %rbp
	cmove	%r12, %r13
	testb	$1, %r14b
	cmove	%r12, %rbp
	xorl	%ebx, %ebx
.L246:
	xorl	%r9d, %r9d
	xorl	%r8d, %r8d
	movq	%rbp, %rcx
	xorl	%edx, %edx
	movq	%r13, %rsi
	movl	%ebx, %edi
	call	call_export
	movq	%rax, 288(%rsp,%rbx,8)
	testq	%rax, %rax
	jne	.L302
	leaq	1(%rbx), %rax
	cmpq	$3, %rbx
	je	.L303
	movq	%rax, %rbx
	jmp	.L246
	.p2align 4,,10
	.p2align 3
.L218:
	movq	128(%rsp), %rax
	cmpq	%rax, %r15
	jb	.L223
	movl	48(%rsp), %edi
	movq	%rbp, %rbx
	testl	%edi, %edi
	je	.L226
	movq	144(%rsp), %rbx
	movq	%r15, %rax
	subq	%rbx, %rax
	leaq	1(%rbp), %rbx
	addq	%rbp, %rax
	cmpl	$1, %edi
	cmove	%rax, %rbx
.L226:
	movq	136(%rsp), %rax
	leaq	(%rbx,%rax), %r12
	jmp	.L224
	.p2align 4,,10
	.p2align 3
.L298:
	movq	72(%rsp), %r13
	movq	56(%rsp), %rdx
	movq	96(%rsp), %rdi
	movq	%r13, %rsi
	call	memcpy
	movq	56(%rsp), %rsi
	movl	$1, %edx
	movq	%r13, %rdi
	call	mprotect
	testl	%eax, %eax
	je	.L231
.L232:
	movl	$.LC23, %edi
	call	fail
	.p2align 4,,10
	.p2align 3
.L221:
	movq	16(%rsp), %rbx
	movq	56(%rsp), %r12
	leaq	3(%rbx), %rax
	cmpq	%rax, %r12
	jb	.L223
	movq	72(%rsp), %rax
	subq	%rbx, %r12
	movq	%rbp, %rbx
	addq	%rax, %r12
	jmp	.L224
	.p2align 4,,10
	.p2align 3
.L295:
	movq	40(%rsp), %rdx
	leaq	8624(%rsp), %rsi
	leaq	416(%rsp), %rdi
	call	memcmp
	testl	%eax, %eax
	je	.L211
.L210:
	movl	$.LC18, %edi
	call	fail
	.p2align 4,,10
	.p2align 3
.L297:
	movq	8(%rsp), %rcx
	movq	%r15, %rbx
	subq	%rcx, %rbx
	addq	%rbp, %rbx
	cmpq	%rax, 56(%rsp)
	jb	.L223
	movq	72(%rsp), %r12
	jmp	.L224
.L296:
	movq	%rax, %rdx
	jmp	.L214
.L264:
	movb	%al, 104(%rsp)
	jmp	.L211
.L303:
	movq	80(%rsp), %rax
	movq	312(%rsp), %r9
	movl	%r14d, %esi
	movl	$.LC29, %edi
	movq	304(%rsp), %r8
	movq	296(%rsp), %rcx
	addl	$1, %r14d
	leaq	1(%rax,%rbx), %rax
	movq	288(%rsp), %rdx
	movq	%rax, 80(%rsp)
	xorl	%eax, %eax
	call	printf
	cmpl	$4, %r14d
	jne	.L247
	xorl	%edx, %edx
	xorl	%esi, %esi
	xorl	%edi, %edi
	call	linux_reference___bitmap_weight_and
	testl	%eax, %eax
	jne	.L248
	xorl	%edx, %edx
	xorl	%esi, %esi
	xorl	%edi, %edi
	call	linux_reference___bitmap_weight_andnot
	testl	%eax, %eax
	jne	.L248
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	xorl	%esi, %esi
	xorl	%edi, %edi
	call	reference_constant
	testq	%rax, %rax
	jne	.L248
	xorl	%edx, %edx
	xorl	%esi, %esi
	xorl	%edi, %edi
	movl	$1, %ecx
	call	reference_constant
	testq	%rax, %rax
	jne	.L248
	movq	168(%rsp), %r13
	movl	$3, %edx
	movq	%r15, %rsi
	movq	%r13, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L219
	movq	%r15, %rdx
	movl	$165, %esi
	movq	%r13, %rdi
	call	memset
	movl	$16, %edx
	movl	$255, %esi
	movq	%r13, %rdi
	call	memset
	movq	32(%rsp), %rdi
	movq	%r15, %rdx
	movq	%r13, %rsi
	call	memcpy
	movl	$1, %edx
	movq	%r15, %rsi
	movq	%r13, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L232
	movq	.LC31(%rip), %rax
	movq	%r15, 8(%rsp)
	xorl	%r12d, %r12d
	leaq	208(%rsp), %rbx
	movl	$65, 216(%rsp)
	movq	%rax, 208(%rsp)
.L253:
	movl	(%rbx), %ecx
	xorl	%r15d, %r15d
	movq	%rbx, 48(%rsp)
	movl	%r12d, %ebx
	movl	%r15d, %r12d
	movq	%rcx, %rsi
	addq	$63, %rcx
	shrq	$6, %rcx
	movl	%esi, 16(%rsp)
	salq	$3, %rcx
	leaq	-1(%rcx), %rdi
.L250:
	movq	%rcx, 24(%rsp)
	testb	%r12b, %r12b
	movq	%rdi, %r14
	movq	%rcx, %rbp
	movq	%rdi, 40(%rsp)
	cmovne	%rcx, %r14
	cmovne	%rdi, %rbp
	xorl	%r15d, %r15d
.L251:
	subq	$8, %rsp
	.cfi_def_cfa_offset 33320
	movl	%ebx, %edi
	pushq	%rbp
	.cfi_def_cfa_offset 33328
	xorl	%r8d, %r8d
	movl	%r12d, %edx
	movq	%r13, %r9
	pushq	%r13
	.cfi_def_cfa_offset 33336
	movl	%r15d, %ecx
	addl	$1, %ebx
	pushq	%r14
	.cfi_def_cfa_offset 33344
	movl	48(%rsp), %esi
	call	expect_short_trap
	movq	40(%rsp), %rdx
	movq	64(%rsp), %rdi
	movq	%r13, %rsi
	addq	$32, %rsp
	.cfi_def_cfa_offset 33312
	call	memcmp
	testl	%eax, %eax
	jne	.L236
	addl	$1, %r15d
	cmpl	$4, %r15d
	jne	.L251
	leal	1(%r12), %eax
	movq	24(%rsp), %rcx
	movq	40(%rsp), %rdi
	movl	$1, %r12d
	cmpl	$2, %eax
	jne	.L250
	movl	%ebx, %r12d
	movq	48(%rsp), %rbx
	leaq	220(%rsp), %rax
	addq	$4, %rbx
	cmpq	%rbx, %rax
	jne	.L253
	movq	8(%rsp), %r15
	movl	%r12d, %edi
	movq	32(%rsp), %rbp
	xorl	%ebx, %ebx
	movq	168(%rsp), %r12
	movq	%r15, %r14
.L254:
	xorl	%r13d, %r13d
	movq	%rbp, %r15
	cmpl	$1, %ebx
	je	.L270
.L305:
	movq	152(%rsp), %r9
	movq	%r12, %rdx
	xorl	%eax, %eax
	movl	$8, %ecx
.L255:
	subq	$8, %rsp
	.cfi_def_cfa_offset 33320
	movl	$1, %esi
	leal	1(%rdi), %ebp
	movl	$1, %r8d
	pushq	%rcx
	.cfi_def_cfa_offset 33328
	movl	%r13d, %ecx
	pushq	%rdx
	.cfi_def_cfa_offset 33336
	movl	%ebx, %edx
	pushq	%rax
	.cfi_def_cfa_offset 33344
	call	expect_short_trap
	addq	$32, %rsp
	.cfi_def_cfa_offset 33312
	movq	%r14, %rdx
	movq	%r12, %rsi
	movq	%r15, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L236
	addl	$1, %r13d
	cmpl	$4, %r13d
	je	.L304
	movl	%ebp, %edi
	cmpl	$1, %ebx
	jne	.L305
.L270:
	movq	152(%rsp), %rdx
	xorl	%ecx, %ecx
	movq	%r12, %r9
	movl	$8, %eax
	jmp	.L255
.L304:
	movq	%r15, %rax
	movl	%ebp, %r15d
	movq	%rax, %rbp
	leal	1(%rbx), %eax
	movl	$1, %ebx
	cmpl	$2, %eax
	je	.L257
	movl	%r15d, %edi
	jmp	.L254
.L257:
	cmpq	$20176, 80(%rsp)
	jne	.L272
	cmpl	$32, %r15d
	jne	.L272
	movl	$20176, %esi
	movl	$20208, %edx
	movl	$.LC33, %edi
	xorl	%eax, %eax
	call	printf
	movq	32(%rsp), %rdi
	call	free
	movq	96(%rsp), %rdi
	call	free
	movq	352(%rsp), %rsi
	movq	152(%rsp), %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L261
	movq	400(%rsp), %rsi
	movq	160(%rsp), %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L261
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	jne	.L261
	addq	$33256, %rsp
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
.L299:
	.cfi_restore_state
	movl	$.LC24, %edi
	call	fail
.L203:
	movl	$.LC16, %edi
	call	fail
.L212:
	movl	$.LC19, %edi
	call	fail
.L228:
	movl	$.LC22, %edi
	call	fail
.L201:
	movl	$.LC10, %edi
	call	fail
.L219:
	movl	$.LC20, %edi
	call	fail
.L223:
	movl	$.LC21, %edi
	call	fail
.L294:
	movl	$.LC17, %edi
	call	fail
.L197:
	movl	$.LC12, %edi
	call	fail
.L199:
	movl	$.LC13, %edi
	call	fail
.L293:
	movl	$.LC9, %edi
	call	fail
.L292:
	movl	$.LC7, %edi
	call	fail
.L242:
	movl	$.LC27, %edi
	call	fail
.L302:
	movl	$.LC28, %edi
	call	fail
.L248:
	movl	$.LC30, %edi
	call	fail
.L272:
	movl	$.LC32, %edi
	call	fail
.L261:
	movl	$.LC34, %edi
	call	fail
	.cfi_endproc
.LFE48:
	.size	main, .-main
	.section	.rodata.cst8,"aM",@progbits,8
	.align 8
.LC15:
	.long	0
	.long	1
	.align 8
.LC31:
	.long	1
	.long	64
	.ident	"GCC: (Debian 14.2.0-19) 14.2.0"
	.section	.note.GNU-stack,"",@progbits
