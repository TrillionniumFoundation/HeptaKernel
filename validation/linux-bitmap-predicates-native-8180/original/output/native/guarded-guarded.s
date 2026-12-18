	.file	"guarded.c"
	.text
	.section	.rodata.str1.1,"aMS",@progbits,1
.LC0:
	.string	"BITMAP_PREDICATES_FAILURE %s\n"
	.text
	.p2align 4
	.type	fail, @function
fail:
.LFB29:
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
.LFE29:
	.size	fail, .-fail
	.section	.rodata.str1.1
.LC1:
	.string	"guard mapping"
.LC2:
	.string	"whole mapping snapshot"
	.text
	.p2align 4
	.type	make_guarded, @function
make_guarded:
.LFB35:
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
.LFE35:
	.size	make_guarded, .-make_guarded
	.p2align 4
	.type	call_export, @function
call_export:
.LFB33:
	.cfi_startproc
	movl	%edi, %eax
	subq	$8, %rsp
	.cfi_def_cfa_offset 16
	movq	%rsi, %rdi
	movq	%rdx, %rsi
	movq	%rcx, %rdx
	movq	%r8, %rcx
	movl	%r9d, %r8d
	cmpl	$5, %eax
	ja	.L11
	jmp	*.L13(,%rax,8)
	.section	.rodata
	.align 8
	.align 4
.L13:
	.quad	.L11
	.quad	.L17
	.quad	.L16
	.quad	.L15
	.quad	.L14
	.quad	.L12
	.text
	.p2align 4,,10
	.p2align 3
.L12:
	call	bitmap_subset
	addq	$8, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	movzbl	%al, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L17:
	.cfi_restore_state
	call	__bitmap_intersects
	addq	$8, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	movzbl	%al, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L16:
	.cfi_restore_state
	call	__bitmap_subset
	addq	$8, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	movzbl	%al, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L15:
	.cfi_restore_state
	call	bitmap_equal
	addq	$8, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	movzbl	%al, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L14:
	.cfi_restore_state
	call	bitmap_intersects
	addq	$8, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	movzbl	%al, %eax
	ret
.L11:
	.cfi_restore_state
	call	__bitmap_equal
	addq	$8, %rsp
	.cfi_def_cfa_offset 8
	movzbl	%al, %eax
	ret
	.cfi_endproc
.LFE33:
	.size	call_export, .-call_export
	.section	.rodata.str1.1
.LC3:
	.string	"pre-fork output flush"
.LC4:
	.string	"bounded trap-control fork"
	.section	.rodata.str1.8,"aMS",@progbits,1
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
.LFB40:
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
	jne	.L30
	call	fork
	movl	%eax, %ebx
	testl	%eax, %eax
	js	.L31
	je	.L32
	movl	$0, 28(%rsp)
	leaq	28(%rsp), %rbp
	jmp	.L25
	.p2align 4,,10
	.p2align 3
.L33:
	call	__errno_location
	cmpl	$4, (%rax)
	jne	.L26
.L25:
	xorl	%edx, %edx
	movq	%rbp, %rsi
	movl	%ebx, %edi
	call	waitpid
	testl	%eax, %eax
	js	.L33
	cmpl	%eax, %ebx
	jne	.L26
	movl	28(%rsp), %eax
	movl	%eax, %edx
	andl	$127, %edx
	addl	$1, %edx
	cmpb	$1, %dl
	jle	.L26
	andl	$127, %eax
	cmpl	$4, %eax
	jne	.L26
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
.L26:
	.cfi_restore_state
	movl	$.LC5, %edi
	call	fail
.L32:
	movq	112(%rsp), %r8
	movq	104(%rsp), %rcx
	movl	%r13d, %edi
	movl	%r12d, %r9d
	movq	96(%rsp), %rdx
	movq	%rbp, %rsi
	call	call_export
	movl	$97, %edi
	call	_exit
.L31:
	movl	$.LC4, %edi
	call	fail
.L30:
	movl	$.LC3, %edi
	call	fail
	.cfi_endproc
.LFE40:
	.size	expect_short_trap, .-expect_short_trap
	.p2align 4
	.globl	linux_reference___bitmap_equal
	.type	linux_reference___bitmap_equal, @function
linux_reference___bitmap_equal:
.LFB23:
	.cfi_startproc
	movl	%edx, %eax
	shrl	$6, %eax
	je	.L35
	leal	1(%rax), %r9d
	movl	$1, %eax
	jmp	.L37
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L45:
	leaq	1(%rax), %r8
	cmpq	%r9, %r8
	je	.L35
	movq	%r8, %rax
.L37:
	movq	-8(%rsi,%rax,8), %rcx
	cmpq	%rcx, -8(%rdi,%rax,8)
	je	.L45
	xorl	%ecx, %ecx
.L34:
	movl	%ecx, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L35:
	movl	$1, %ecx
	testb	$63, %dl
	je	.L34
	movl	%eax, %eax
	negl	%edx
	movq	(%rdi,%rax,8), %rcx
	xorq	(%rsi,%rax,8), %rcx
	movq	$-1, %rax
	movq	%rcx, %rsi
	movl	%edx, %ecx
	shrq	%cl, %rax
	testq	%rax, %rsi
	sete	%cl
	movl	%ecx, %eax
	ret
	.cfi_endproc
.LFE23:
	.size	linux_reference___bitmap_equal, .-linux_reference___bitmap_equal
	.p2align 4
	.globl	linux_reference___bitmap_intersects
	.type	linux_reference___bitmap_intersects, @function
linux_reference___bitmap_intersects:
.LFB24:
	.cfi_startproc
	movl	%edx, %eax
	movq	%rdi, %r8
	shrl	$6, %eax
	je	.L47
	leal	1(%rax), %r9d
	movl	$1, %eax
	jmp	.L49
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L57:
	leaq	1(%rax), %rdi
	cmpq	%rdi, %r9
	je	.L47
	movq	%rdi, %rax
.L49:
	movq	-8(%r8,%rax,8), %rdi
	andq	-8(%rsi,%rax,8), %rdi
	je	.L57
	movl	$1, %ecx
.L46:
	movl	%ecx, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L47:
	xorl	%ecx, %ecx
	testb	$63, %dl
	je	.L46
	movl	%eax, %eax
	negl	%edx
	movq	(%r8,%rax,8), %rcx
	andq	(%rsi,%rax,8), %rcx
	movq	$-1, %rax
	movq	%rcx, %rsi
	movl	%edx, %ecx
	shrq	%cl, %rax
	testq	%rax, %rsi
	setne	%cl
	movl	%ecx, %eax
	ret
	.cfi_endproc
.LFE24:
	.size	linux_reference___bitmap_intersects, .-linux_reference___bitmap_intersects
	.p2align 4
	.globl	linux_reference___bitmap_subset
	.type	linux_reference___bitmap_subset, @function
linux_reference___bitmap_subset:
.LFB25:
	.cfi_startproc
	movq	%rdi, %r8
	movq	%rsi, %rdi
	movl	%edx, %esi
	shrl	$6, %esi
	je	.L59
	leal	1(%rsi), %r9d
	movl	$1, %esi
	jmp	.L61
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L69:
	leaq	1(%rsi), %rax
	cmpq	%rax, %r9
	je	.L59
	movq	%rax, %rsi
.L61:
	movq	-8(%rdi,%rsi,8), %rax
	notq	%rax
	andq	-8(%r8,%rsi,8), %rax
	je	.L69
	xorl	%eax, %eax
.L58:
	ret
	.p2align 4,,10
	.p2align 3
.L59:
	movl	$1, %eax
	testb	$63, %dl
	je	.L58
	movl	%esi, %esi
	negl	%edx
	movq	$-1, %rax
	movl	%edx, %ecx
	movq	(%rdi,%rsi,8), %rdx
	shrq	%cl, %rax
	andq	(%r8,%rsi,8), %rax
	notq	%rdx
	testq	%rax, %rdx
	sete	%al
	ret
	.cfi_endproc
.LFE25:
	.size	linux_reference___bitmap_subset, .-linux_reference___bitmap_subset
	.p2align 4
	.type	reference_constant, @function
reference_constant:
.LFB34:
	.cfi_startproc
	testl	%ecx, %ecx
	jne	.L71
	subq	$8, %rsp
	.cfi_def_cfa_offset 16
	cmpl	$256, %edx
	ja	.L72
	movl	%edx, %eax
	jmp	*.L75(,%rax,8)
	.section	.rodata
	.align 8
	.align 4
.L75:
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
	.quad	.L128
	.quad	.L127
	.quad	.L126
	.quad	.L125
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
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L83
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L82
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L81
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L80
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L79
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L78
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L77
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L76
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L73
	.quad	.L74
	.text
	.p2align 4,,10
	.p2align 3
.L71:
	.cfi_def_cfa_offset 8
	cmpl	$1, %ecx
	je	.L353
	cmpl	$256, %edx
	ja	.L231
	movl	%edx, %eax
	jmp	*.L234(,%rax,8)
	.section	.rodata
	.align 8
	.align 4
.L234:
	.quad	.L324
	.quad	.L306
	.quad	.L305
	.quad	.L304
	.quad	.L303
	.quad	.L302
	.quad	.L301
	.quad	.L300
	.quad	.L299
	.quad	.L298
	.quad	.L297
	.quad	.L296
	.quad	.L295
	.quad	.L294
	.quad	.L293
	.quad	.L292
	.quad	.L291
	.quad	.L290
	.quad	.L289
	.quad	.L288
	.quad	.L287
	.quad	.L286
	.quad	.L285
	.quad	.L284
	.quad	.L283
	.quad	.L282
	.quad	.L281
	.quad	.L280
	.quad	.L279
	.quad	.L278
	.quad	.L277
	.quad	.L276
	.quad	.L275
	.quad	.L274
	.quad	.L273
	.quad	.L272
	.quad	.L271
	.quad	.L270
	.quad	.L269
	.quad	.L268
	.quad	.L267
	.quad	.L266
	.quad	.L265
	.quad	.L264
	.quad	.L263
	.quad	.L262
	.quad	.L261
	.quad	.L260
	.quad	.L259
	.quad	.L258
	.quad	.L257
	.quad	.L256
	.quad	.L255
	.quad	.L254
	.quad	.L253
	.quad	.L252
	.quad	.L251
	.quad	.L250
	.quad	.L249
	.quad	.L248
	.quad	.L247
	.quad	.L246
	.quad	.L245
	.quad	.L244
	.quad	.L243
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L242
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L241
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L240
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L239
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L238
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L237
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L236
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L235
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L232
	.quad	.L325
	.text
	.p2align 4,,10
	.p2align 3
.L353:
	cmpl	$256, %edx
	ja	.L153
	movl	%edx, %eax
	jmp	*.L156(,%rax,8)
	.section	.rodata
	.align 8
	.align 4
.L156:
	.quad	.L309
	.quad	.L228
	.quad	.L227
	.quad	.L226
	.quad	.L225
	.quad	.L224
	.quad	.L223
	.quad	.L222
	.quad	.L221
	.quad	.L220
	.quad	.L219
	.quad	.L218
	.quad	.L217
	.quad	.L216
	.quad	.L215
	.quad	.L214
	.quad	.L213
	.quad	.L212
	.quad	.L211
	.quad	.L210
	.quad	.L209
	.quad	.L208
	.quad	.L207
	.quad	.L206
	.quad	.L205
	.quad	.L204
	.quad	.L203
	.quad	.L202
	.quad	.L201
	.quad	.L200
	.quad	.L199
	.quad	.L198
	.quad	.L197
	.quad	.L196
	.quad	.L195
	.quad	.L194
	.quad	.L193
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
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L164
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L163
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L162
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L161
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L160
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L159
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L158
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L157
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L154
	.quad	.L310
	.text
	.p2align 4,,10
	.p2align 3
.L73:
	.cfi_def_cfa_offset 16
	addq	$8, %rsp
	.cfi_def_cfa_offset 8
	jmp	linux_reference___bitmap_equal
	.p2align 4,,10
	.p2align 3
.L232:
	jmp	linux_reference___bitmap_subset
	.p2align 4,,10
	.p2align 3
.L154:
	jmp	linux_reference___bitmap_intersects
	.p2align 4,,10
	.p2align 3
.L72:
	.cfi_def_cfa_offset 16
	cmpl	$4096, %edx
	je	.L149
	cmpl	$65536, %edx
	jne	.L73
	movl	$8192, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
.L70:
	addq	$8, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	ret
.L144:
	.cfi_restore_state
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testb	$15, %al
	sete	%al
	jmp	.L70
.L118:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$1073741823, %eax
	sete	%al
	jmp	.L70
.L117:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$2147483647, %eax
	sete	%al
	jmp	.L70
.L116:
	movl	(%rdi), %eax
	cmpl	%eax, (%rsi)
	sete	%al
	jmp	.L70
.L115:
	movabsq	$8589934591, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L114:
	movabsq	$17179869183, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L113:
	movabsq	$34359738367, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L112:
	movabsq	$68719476735, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L111:
	movabsq	$137438953471, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L110:
	movabsq	$274877906943, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L109:
	movabsq	$549755813887, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L108:
	movabsq	$1099511627775, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L107:
	movabsq	$2199023255551, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L106:
	movabsq	$4398046511103, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L105:
	movabsq	$8796093022207, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L104:
	movabsq	$17592186044415, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L103:
	movabsq	$35184372088831, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L102:
	movabsq	$70368744177663, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L101:
	movabsq	$140737488355327, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L100:
	movabsq	$281474976710655, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L99:
	movabsq	$562949953421311, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L98:
	movabsq	$1125899906842623, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L97:
	movabsq	$2251799813685247, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L96:
	movabsq	$4503599627370495, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L95:
	movabsq	$9007199254740991, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L94:
	movabsq	$18014398509481983, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L93:
	movabsq	$36028797018963967, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L92:
	movabsq	$72057594037927935, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L91:
	movabsq	$144115188075855871, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L90:
	movabsq	$288230376151711743, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L89:
	movabsq	$576460752303423487, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L88:
	movabsq	$1152921504606846975, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L87:
	movabsq	$2305843009213693951, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L134:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$16383, %eax
	sete	%al
	jmp	.L70
.L133:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$32767, %eax
	sete	%al
	jmp	.L70
.L132:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testw	%ax, %ax
	sete	%al
	jmp	.L70
.L131:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$131071, %eax
	sete	%al
	jmp	.L70
.L130:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$262143, %eax
	sete	%al
	jmp	.L70
.L129:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$524287, %eax
	sete	%al
	jmp	.L70
.L128:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$1048575, %eax
	sete	%al
	jmp	.L70
.L127:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$2097151, %eax
	sete	%al
	jmp	.L70
.L126:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$4194303, %eax
	sete	%al
	jmp	.L70
.L125:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$8388607, %eax
	sete	%al
	jmp	.L70
.L124:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$16777215, %eax
	sete	%al
	jmp	.L70
.L123:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$33554431, %eax
	sete	%al
	jmp	.L70
.L122:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$67108863, %eax
	sete	%al
	jmp	.L70
.L121:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$134217727, %eax
	sete	%al
	jmp	.L70
.L120:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$268435455, %eax
	sete	%al
	jmp	.L70
.L119:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$536870911, %eax
	sete	%al
	jmp	.L70
.L142:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testb	$63, %al
	sete	%al
	jmp	.L70
.L141:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testb	$127, %al
	sete	%al
	jmp	.L70
.L140:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testb	%al, %al
	sete	%al
	jmp	.L70
.L139:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$511, %eax
	sete	%al
	jmp	.L70
.L138:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$1023, %eax
	sete	%al
	jmp	.L70
.L137:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$2047, %eax
	sete	%al
	jmp	.L70
.L136:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$4095, %eax
	sete	%al
	jmp	.L70
.L135:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testl	$8191, %eax
	sete	%al
	jmp	.L70
.L86:
	movabsq	$4611686018427387903, %rdx
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testq	%rdx, %rax
	sete	%al
	jmp	.L70
.L85:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	btrq	$63, %rax
	testq	%rax, %rax
	sete	%al
	jmp	.L70
.L84:
	movq	(%rsi), %rax
	cmpq	%rax, (%rdi)
	sete	%al
	jmp	.L70
.L83:
	movl	$9, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L82:
	movl	$10, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L81:
	movl	$11, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L80:
	movl	$12, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L79:
	movl	$13, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L78:
	movl	$14, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L77:
	movl	$15, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L76:
	movl	$16, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L74:
	movl	$32, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L148:
	xorl	%edx, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L147:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	notq	%rax
	andl	$1, %eax
	jmp	.L70
.L146:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testb	$3, %al
	sete	%al
	jmp	.L70
.L145:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testb	$7, %al
	sete	%al
	jmp	.L70
.L143:
	movq	(%rdi), %rax
	xorq	(%rsi), %rax
	testb	$31, %al
	sete	%al
	jmp	.L70
.L239:
	.cfi_def_cfa_offset 8
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	jne	.L332
	movq	8(%rsi), %rax
	notq	%rax
	testl	%eax, 8(%rdi)
	sete	%al
	ret
	.p2align 4,,10
	.p2align 3
.L238:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	jne	.L333
	movabsq	$1099511627775, %rdx
	movq	8(%rsi), %rax
	notq	%rax
	andq	8(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
	.p2align 4,,10
	.p2align 3
.L237:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	jne	.L334
	movabsq	$281474976710655, %rdx
	movq	8(%rsi), %rax
	notq	%rax
	andq	8(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
	.p2align 4,,10
	.p2align 3
.L236:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	jne	.L335
	movabsq	$72057594037927935, %rdx
	movq	8(%rsi), %rax
	notq	%rax
	andq	8(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
	.p2align 4,,10
	.p2align 3
.L242:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	jne	.L329
	movq	8(%rsi), %rax
	notq	%rax
	andq	8(%rdi), %rax
	testb	%al, %al
	sete	%al
	ret
	.p2align 4,,10
	.p2align 3
.L241:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	jne	.L330
	movq	8(%rsi), %rax
	notq	%rax
	andq	8(%rdi), %rax
	testw	%ax, %ax
	sete	%al
	ret
	.p2align 4,,10
	.p2align 3
.L240:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	jne	.L331
	movq	8(%rsi), %rax
	notq	%rax
	andq	8(%rdi), %rax
	testl	$16777215, %eax
	sete	%al
	ret
.L253:
	movabsq	$18014398509481983, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L245:
	movabsq	$4611686018427387903, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L244:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	btrq	$63, %rax
	testq	%rax, %rax
	sete	%al
	ret
.L243:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	sete	%al
	ret
.L235:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	jne	.L328
	movq	8(%rsi), %rax
	notq	%rax
	andq	8(%rdi), %rax
	sete	%al
	ret
.L306:
	movq	(%rdi), %rax
	notq	%rax
	orq	(%rsi), %rax
	andl	$1, %eax
	ret
.L249:
	movabsq	$288230376151711743, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L248:
	movabsq	$576460752303423487, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L247:
	movabsq	$1152921504606846975, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L246:
	movabsq	$2305843009213693951, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L251:
	movabsq	$72057594037927935, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L250:
	movabsq	$144115188075855871, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L252:
	movabsq	$36028797018963967, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L289:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$262143, %eax
	sete	%al
	ret
.L288:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$524287, %eax
	sete	%al
	ret
.L287:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$1048575, %eax
	sete	%al
	ret
.L286:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$2097151, %eax
	sete	%al
	ret
.L285:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$4194303, %eax
	sete	%al
	ret
.L284:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$8388607, %eax
	sete	%al
	ret
.L283:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$16777215, %eax
	sete	%al
	ret
.L282:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$33554431, %eax
	sete	%al
	ret
.L281:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$67108863, %eax
	sete	%al
	ret
.L280:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$134217727, %eax
	sete	%al
	ret
.L279:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$268435455, %eax
	sete	%al
	ret
.L278:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$536870911, %eax
	sete	%al
	ret
.L277:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$1073741823, %eax
	sete	%al
	ret
.L276:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$2147483647, %eax
	sete	%al
	ret
.L275:
	movq	(%rsi), %rax
	notq	%rax
	testl	%eax, (%rdi)
	sete	%al
	ret
.L274:
	movabsq	$8589934591, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L273:
	movabsq	$17179869183, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L272:
	movabsq	$34359738367, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L271:
	movabsq	$68719476735, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L270:
	movabsq	$137438953471, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L269:
	movabsq	$274877906943, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L268:
	movabsq	$549755813887, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L267:
	movabsq	$1099511627775, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L266:
	movabsq	$2199023255551, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L265:
	movabsq	$4398046511103, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L264:
	movabsq	$8796093022207, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L263:
	movabsq	$17592186044415, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L262:
	movabsq	$35184372088831, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L261:
	movabsq	$70368744177663, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L260:
	movabsq	$140737488355327, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L259:
	movabsq	$281474976710655, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L258:
	movabsq	$562949953421311, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L305:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testb	$3, %al
	sete	%al
	ret
.L304:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testb	$7, %al
	sete	%al
	ret
.L303:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testb	$15, %al
	sete	%al
	ret
.L302:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testb	$31, %al
	sete	%al
	ret
.L301:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testb	$63, %al
	sete	%al
	ret
.L300:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testb	$127, %al
	sete	%al
	ret
.L299:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testb	%al, %al
	sete	%al
	ret
.L298:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$511, %eax
	sete	%al
	ret
.L297:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$1023, %eax
	sete	%al
	ret
.L296:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$2047, %eax
	sete	%al
	ret
.L295:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$4095, %eax
	sete	%al
	ret
.L294:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$8191, %eax
	sete	%al
	ret
.L293:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$16383, %eax
	sete	%al
	ret
.L292:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$32767, %eax
	sete	%al
	ret
.L291:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testw	%ax, %ax
	sete	%al
	ret
.L290:
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testl	$131071, %eax
	sete	%al
	ret
.L257:
	movabsq	$1125899906842623, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L256:
	movabsq	$2251799813685247, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L255:
	movabsq	$4503599627370495, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L254:
	movabsq	$9007199254740991, %rdx
	movq	(%rsi), %rax
	notq	%rax
	andq	(%rdi), %rax
	testq	%rdx, %rax
	sete	%al
	ret
.L325:
	xorl	%edx, %edx
	.p2align 5
	.p2align 4
	.p2align 3
.L233:
	movq	(%rsi,%rdx), %rax
	notq	%rax
	andq	(%rdi,%rdx), %rax
	jne	.L336
	addq	$8, %rdx
	cmpq	$32, %rdx
	jne	.L233
	movl	$1, %eax
	ret
.L324:
	movl	$1, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L158:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	jne	.L320
	movabsq	$72057594037927935, %rdx
	movq	8(%rdi), %rax
	andq	8(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
	.p2align 4,,10
	.p2align 3
.L159:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	jne	.L319
	movabsq	$281474976710655, %rdx
	movq	8(%rdi), %rax
	andq	8(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
	.p2align 4,,10
	.p2align 3
.L163:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	jne	.L315
	movq	8(%rdi), %rax
	andq	8(%rsi), %rax
	testw	%ax, %ax
	setne	%al
	ret
	.p2align 4,,10
	.p2align 3
.L161:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	jne	.L317
	movq	8(%rdi), %rax
	testl	%eax, 8(%rsi)
	setne	%al
	ret
	.p2align 4,,10
	.p2align 3
.L164:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	jne	.L314
	movq	8(%rdi), %rax
	andq	8(%rsi), %rax
	testb	%al, %al
	setne	%al
	ret
	.p2align 4,,10
	.p2align 3
.L160:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	jne	.L318
	movabsq	$1099511627775, %rdx
	movq	8(%rdi), %rax
	andq	8(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
	.p2align 4,,10
	.p2align 3
.L162:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	jne	.L316
	movq	8(%rdi), %rax
	andq	8(%rsi), %rax
	testl	$16777215, %eax
	setne	%al
	ret
.L157:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	jne	.L313
	movq	8(%rdi), %rax
	andq	8(%rsi), %rax
	setne	%al
	ret
.L227:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testb	$3, %al
	setne	%al
	ret
.L223:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testb	$63, %al
	setne	%al
	ret
.L224:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testb	$31, %al
	setne	%al
	ret
.L225:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testb	$15, %al
	setne	%al
	ret
.L226:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testb	$7, %al
	setne	%al
	ret
.L228:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	andl	$1, %eax
	ret
.L191:
	movabsq	$274877906943, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L192:
	movabsq	$137438953471, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L193:
	movabsq	$68719476735, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L194:
	movabsq	$34359738367, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L195:
	movabsq	$17179869183, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L196:
	movabsq	$8589934591, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L197:
	movq	(%rdi), %rax
	testl	%eax, (%rsi)
	setne	%al
	ret
.L198:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$2147483647, %eax
	setne	%al
	ret
.L199:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$1073741823, %eax
	setne	%al
	ret
.L200:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$536870911, %eax
	setne	%al
	ret
.L201:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$268435455, %eax
	setne	%al
	ret
.L202:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$134217727, %eax
	setne	%al
	ret
.L203:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$67108863, %eax
	setne	%al
	ret
.L204:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$33554431, %eax
	setne	%al
	ret
.L205:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$16777215, %eax
	setne	%al
	ret
.L206:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$8388607, %eax
	setne	%al
	ret
.L207:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$4194303, %eax
	setne	%al
	ret
.L208:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$2097151, %eax
	setne	%al
	ret
.L209:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$1048575, %eax
	setne	%al
	ret
.L210:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$524287, %eax
	setne	%al
	ret
.L211:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$262143, %eax
	setne	%al
	ret
.L212:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$131071, %eax
	setne	%al
	ret
.L213:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testw	%ax, %ax
	setne	%al
	ret
.L214:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$32767, %eax
	setne	%al
	ret
.L215:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$16383, %eax
	setne	%al
	ret
.L216:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$8191, %eax
	setne	%al
	ret
.L217:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$4095, %eax
	setne	%al
	ret
.L218:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$2047, %eax
	setne	%al
	ret
.L219:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$1023, %eax
	setne	%al
	ret
.L220:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testl	$511, %eax
	setne	%al
	ret
.L221:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testb	%al, %al
	setne	%al
	ret
.L222:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testb	$127, %al
	setne	%al
	ret
.L175:
	movabsq	$18014398509481983, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L176:
	movabsq	$9007199254740991, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L177:
	movabsq	$4503599627370495, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L178:
	movabsq	$2251799813685247, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L179:
	movabsq	$1125899906842623, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L180:
	movabsq	$562949953421311, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L181:
	movabsq	$281474976710655, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L182:
	movabsq	$140737488355327, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L183:
	movabsq	$70368744177663, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L184:
	movabsq	$35184372088831, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L185:
	movabsq	$17592186044415, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L186:
	movabsq	$8796093022207, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L187:
	movabsq	$4398046511103, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L188:
	movabsq	$2199023255551, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L189:
	movabsq	$1099511627775, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L190:
	movabsq	$549755813887, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L167:
	movabsq	$4611686018427387903, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L168:
	movabsq	$2305843009213693951, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L169:
	movabsq	$1152921504606846975, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L170:
	movabsq	$576460752303423487, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L171:
	movabsq	$288230376151711743, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L172:
	movabsq	$144115188075855871, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L173:
	movabsq	$72057594037927935, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L174:
	movabsq	$36028797018963967, %rdx
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	testq	%rdx, %rax
	setne	%al
	ret
.L165:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	setne	%al
	ret
.L166:
	movq	(%rdi), %rax
	andq	(%rsi), %rax
	btrq	$63, %rax
	testq	%rax, %rax
	setne	%al
	ret
.L309:
	xorl	%eax, %eax
	ret
.L310:
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L155:
	movq	(%rdi,%rax), %rdx
	andq	(%rsi,%rax), %rdx
	jne	.L321
	addq	$8, %rax
	cmpq	$32, %rax
	jne	.L155
	xorl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L231:
	cmpl	$4096, %edx
	je	.L326
	xorl	%ecx, %ecx
	cmpl	$65536, %edx
	jne	.L232
	.p2align 5
	.p2align 4
	.p2align 3
.L308:
	movq	(%rsi,%rcx), %rax
	notq	%rax
	andq	(%rdi,%rcx), %rax
	jne	.L338
	addq	$8, %rcx
	cmpq	$8192, %rcx
	jne	.L308
	movl	$1, %eax
	ret
.L149:
	.cfi_def_cfa_offset 16
	movl	$512, %edx
	call	memcmp
	testl	%eax, %eax
	sete	%al
	jmp	.L70
.L153:
	.cfi_def_cfa_offset 8
	xorl	%eax, %eax
	cmpl	$4096, %edx
	je	.L229
	cmpl	$65536, %edx
	jne	.L154
	.p2align 5
	.p2align 4
	.p2align 3
.L230:
	movq	(%rdi,%rax), %rdx
	andq	(%rsi,%rax), %rdx
	jne	.L323
	addq	$8, %rax
	cmpq	$8192, %rax
	jne	.L230
	xorl	%eax, %eax
	ret
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L229:
	movq	(%rdi,%rax), %rdx
	andq	(%rsi,%rax), %rdx
	jne	.L322
	addq	$8, %rax
	cmpq	$512, %rax
	jne	.L229
	xorl	%eax, %eax
	ret
.L326:
	xorl	%edx, %edx
	.p2align 5
	.p2align 4
	.p2align 3
.L307:
	movq	(%rsi,%rdx), %rax
	notq	%rax
	andq	(%rdi,%rdx), %rax
	jne	.L337
	addq	$8, %rdx
	cmpq	$512, %rdx
	jne	.L307
	movl	$1, %eax
	ret
.L337:
	xorl	%eax, %eax
	ret
.L338:
	xorl	%eax, %eax
	ret
.L333:
	xorl	%eax, %eax
	ret
.L334:
	xorl	%eax, %eax
	ret
.L329:
	xorl	%eax, %eax
	ret
.L330:
	xorl	%eax, %eax
	ret
.L335:
	xorl	%eax, %eax
	ret
.L332:
	xorl	%eax, %eax
	ret
.L336:
	xorl	%eax, %eax
	ret
.L331:
	xorl	%eax, %eax
	ret
.L320:
	movl	$1, %eax
	ret
.L314:
	movl	$1, %eax
	ret
.L315:
	movl	$1, %eax
	ret
.L318:
	movl	$1, %eax
	ret
.L322:
	movl	$1, %eax
	ret
.L323:
	movl	$1, %eax
	ret
.L321:
	movl	$1, %eax
	ret
.L319:
	movl	$1, %eax
	ret
.L317:
	movl	$1, %eax
	ret
.L316:
	movl	$1, %eax
	ret
.L328:
	xorl	%eax, %eax
	ret
.L313:
	movl	$1, %eax
	ret
	.cfi_endproc
.LFE34:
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
	.string	"BPREDS01"
.LC12:
	.string	"fixed fixture header"
.LC13:
	.string	"page geometry"
.LC14:
	.string	"BITMAP_PREDICATES_GUARDED_V1\n"
	.section	.rodata.str1.8
	.align 8
.LC16:
	.string	"fixed row fields and independent extents"
	.align 8
.LC17:
	.string	"independent valid-bit predicates"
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
	.string	"HIA canonical bool generic/public result"
	.align 8
.LC25:
	.string	"all accessible bytes unchanged"
	.align 8
.LC26:
	.string	"ROW,%u,%u,%u,%u,%lu,%lu,%u,%u,%u,%lu,%lu,%lu,%lu,%lu,%lu,%016lx,%016lx\n"
	.section	.rodata.str1.1
.LC27:
	.string	"complete fixture EOF"
	.section	.rodata.str1.8
	.align 8
.LC28:
	.string	"zero length no-read on both pointers"
	.align 8
.LC29:
	.string	"ZERO,%u,%lu,%lu,%lu,%lu,%lu,%lu\n"
	.align 8
.LC30:
	.string	"original zero-length references"
	.align 8
.LC32:
	.string	"decisive first word must not touch either suffix"
	.align 8
.LC33:
	.string	"original short-circuit full-word reference"
	.section	.rodata.str1.1
.LC34:
	.string	"EARLY,%u,%u,%u,%lu\n"
	.section	.rodata.str1.8
	.align 8
.LC36:
	.string	"all returned, early and trapped entries counted separately"
	.align 8
.LC37:
	.string	"DONE,1680,3,6,24,18,48,%lu,%lu\n"
	.section	.rodata.str1.1
.LC38:
	.string	"final release"
	.section	.text.startup,"ax",@progbits
	.p2align 4
	.globl	main
	.type	main, @function
main:
.LFB41:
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
	subq	$33304, %rsp
	.cfi_def_cfa_offset 33360
	cmpl	$2, %edi
	jne	.L468
	movq	8(%rsi), %rdi
	movl	$.LC8, %esi
	call	fopen
	movq	%rax, 112(%rsp)
	testq	%rax, %rax
	je	.L469
	movq	112(%rsp), %rcx
	movl	$16, %edx
	movl	$1, %esi
	leaq	240(%rsp), %rbx
	movq	%rbx, %rdi
	call	fread
	cmpq	$16, %rax
	jne	.L362
	movl	$8, %edx
	movl	$.LC11, %esi
	movq	%rbx, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L358
	cmpl	$1680, 248(%rsp)
	jne	.L358
	cmpl	$8200, 252(%rsp)
	jne	.L358
	movl	$30, %edi
	call	sysconf
	movq	%rax, %rbx
	testq	%rax, %rax
	jle	.L360
	testb	$7, %al
	jne	.L360
	movq	%rax, %rsi
	leaq	320(%rsp), %rdi
	call	make_guarded
	movq	320(%rsp), %rax
	movq	%rbx, %rsi
	leaq	368(%rsp), %rdi
	movq	328(%rsp), %r15
	movq	344(%rsp), %r14
	movq	%rax, 144(%rsp)
	movq	336(%rsp), %rax
	movq	%rax, 24(%rsp)
	call	make_guarded
	movq	368(%rsp), %rax
	movl	$.LC14, %edi
	movq	%rax, 152(%rsp)
	movq	376(%rsp), %rax
	movq	%rax, 56(%rsp)
	movq	384(%rsp), %rax
	movq	%rax, 80(%rsp)
	movq	392(%rsp), %rax
	movq	%rax, 40(%rsp)
	xorl	%eax, %eax
	call	printf
	movl	$0, 76(%rsp)
	movq	$0, 88(%rsp)
	.p2align 4
	.p2align 3
.L401:
	movq	112(%rsp), %rcx
	movl	$36, %edx
	movl	$1, %esi
	leaq	272(%rsp), %rdi
	call	fread
	cmpq	$36, %rax
	jne	.L362
	movl	288(%rsp), %eax
	movl	$2863311531, %ecx
	movl	276(%rsp), %edx
	movl	272(%rsp), %edi
	movl	280(%rsp), %r12d
	movl	%eax, 8(%rsp)
	movl	292(%rsp), %eax
	movq	%rdx, %rbx
	addq	$63, %rdx
	movq	296(%rsp), %xmm0
	shrq	$6, %rdx
	movl	284(%rsp), %r13d
	movl	%eax, (%rsp)
	movl	300(%rsp), %eax
	salq	$3, %rdx
	movl	296(%rsp), %ebp
	movd	%xmm0, 72(%rsp)
	movl	%eax, 48(%rsp)
	movl	304(%rsp), %eax
	movq	%xmm0, 176(%rsp)
	movl	%eax, 64(%rsp)
	movl	%eax, 184(%rsp)
	movl	76(%rsp), %eax
	imulq	%rax, %rcx
	shrq	$35, %rcx
	leal	(%rcx,%rcx,2), %esi
	movl	%eax, %ecx
	sall	$2, %esi
	subl	%esi, %ecx
	movl	$1, %esi
	cmpl	$10, %ecx
	je	.L363
	xorl	%esi, %esi
	cmpl	$11, %ecx
	sete	%sil
	addl	%esi, %esi
.L363:
	movq	.LC15(%rip), %rcx
	movl	$7, 200(%rsp)
	movq	%rcx, 192(%rsp)
	movabsq	$12884901888, %rcx
	movq	%rcx, 256(%rsp)
	movabsq	$47244640256, %rcx
	movq	%rcx, 264(%rsp)
	movl	76(%rsp), %ecx
	cmpl	%edi, %ecx
	jne	.L364
	cmpl	$65537, %ebx
	ja	.L364
	movl	%r12d, %edi
	movq	%rdi, 32(%rsp)
	cmpq	%rdx, %rdi
	jne	.L364
	cmpl	%r13d, %esi
	jne	.L364
	movl	$2863311531, %esi
	imulq	%rsi, %rax
	movl	8(%rsp), %esi
	shrq	$33, %rax
	leal	(%rax,%rax,2), %edx
	movl	%ecx, %eax
	subl	%edx, %eax
	cmpl	%esi, 192(%rsp,%rax,4)
	jne	.L364
	movl	%ecx, %eax
	movl	(%rsp), %ecx
	andl	$3, %eax
	cmpl	%ecx, 256(%rsp,%rax,4)
	jne	.L364
	movl	48(%rsp), %eax
	movl	64(%rsp), %esi
	orl	%ebp, %eax
	orl	%esi, %eax
	cmpl	$1, %eax
	ja	.L364
	movq	112(%rsp), %rcx
	movq	32(%rsp), %rdx
	movl	$1, %esi
	leaq	464(%rsp), %rax
	movq	%rax, %rdi
	call	fread
	movq	32(%rsp), %rdi
	cmpq	%rax, %rdi
	jne	.L362
	leaq	8672(%rsp), %rax
	movq	112(%rsp), %rcx
	movq	%rdi, %rdx
	movl	$1, %esi
	movq	%rax, %rdi
	call	fread
	cmpq	%rax, 32(%rsp)
	jne	.L362
	testl	%ebx, %ebx
	je	.L433
	movl	$1, %r10d
	xorl	%r9d, %r9d
	movl	$1, %r8d
	xorl	%edi, %edi
	.p2align 4
	.p2align 3
.L368:
	movl	%edi, %edx
	movl	%edi, %ecx
	shrl	$3, %edx
	andl	$7, %ecx
	movzbl	464(%rsp,%rdx), %eax
	movzbl	8672(%rsp,%rdx), %edx
	sarl	%cl, %eax
	sarl	%cl, %edx
	movl	%eax, %esi
	movl	%edx, %ecx
	andl	$1, %edx
	andl	$1, %esi
	cmpl	%esi, %edx
	sete	%dl
	andl	%ecx, %eax
	addl	$1, %edi
	andl	$1, %eax
	movzbl	%dl, %edx
	orl	%eax, %r9d
	movl	%esi, %eax
	andl	%edx, %r10d
	xorl	$1, %eax
	orl	%ecx, %eax
	andl	%eax, %r8d
	cmpl	%ebx, %edi
	jne	.L368
.L367:
	cmpl	%ebp, %r10d
	movl	64(%rsp), %esi
	setne	%al
	cmpl	%r9d, 48(%rsp)
	setne	%dl
	orl	%edx, %eax
	cmpl	%esi, %r8d
	setne	%dl
	orb	%dl, %al
	movl	%eax, %ebp
	jne	.L470
	cmpl	$1, %r13d
	je	.L471
	cmpl	$2, %r13d
	sete	%al
	testl	%r12d, %r12d
	setne	%dl
	andb	%al, %dl
	movl	%edx, %ebp
	je	.L434
	leal	-1(%r12), %edx
	leaq	465(%rsp), %rdi
	leaq	8672(%rsp), %rsi
	call	memcmp
	testl	%eax, %eax
	jne	.L371
.L372:
	movl	$8200, %edx
	xorl	%esi, %esi
	leaq	16880(%rsp), %rdi
	call	memset
	movl	$8200, %edx
	xorl	%esi, %esi
	leaq	25088(%rsp), %rdi
	call	memset
	movq	32(%rsp), %rdx
	leaq	464(%rsp), %rsi
	leaq	16880(%rsp), %rdi
	call	memcpy
	movq	32(%rsp), %rdx
	leaq	8672(%rsp), %rsi
	leaq	25088(%rsp), %rdi
	call	memcpy
	movl	%ebx, %edx
	leaq	25088(%rsp), %rsi
	leaq	16880(%rsp), %rdi
	movl	%ebx, 172(%rsp)
	call	linux_reference___bitmap_equal
	movl	72(%rsp), %r11d
	movzbl	%al, %eax
	cmpl	%r11d, %eax
	jne	.L373
	movl	%ebx, %edx
	leaq	25088(%rsp), %rsi
	call	linux_reference___bitmap_intersects
	movl	48(%rsp), %r10d
	movzbl	%al, %eax
	cmpl	%r10d, %eax
	jne	.L373
	leaq	16880(%rsp), %rdi
	movl	%ebx, %edx
	leaq	25088(%rsp), %rsi
	call	linux_reference___bitmap_subset
	movl	64(%rsp), %edi
	movzbl	%al, %eax
	cmpl	%edi, %eax
	jne	.L373
	leaq	16880(%rsp), %rax
	movl	172(%rsp), %edx
	leaq	25088(%rsp), %rsi
	movq	%rax, %rdi
	call	linux_reference___bitmap_equal
	movzbl	%al, %eax
	cmpl	%r11d, %eax
	jne	.L373
	movl	172(%rsp), %edx
	leaq	25088(%rsp), %rsi
	call	linux_reference___bitmap_intersects
	movzbl	%al, %eax
	cmpl	%r10d, %eax
	jne	.L373
	leaq	16880(%rsp), %rax
	movl	172(%rsp), %edx
	leaq	25088(%rsp), %rsi
	movq	%rax, %rdi
	call	linux_reference___bitmap_subset
	movl	64(%rsp), %edi
	movzbl	%al, %eax
	cmpl	%edi, %eax
	jne	.L373
	leaq	16880(%rsp), %rax
	xorl	%ecx, %ecx
	movl	%ebx, %edx
	leaq	25088(%rsp), %rsi
	movq	%rax, %rdi
	call	reference_constant
	movl	72(%rsp), %r11d
	movzbl	%al, %eax
	cmpl	%r11d, %eax
	jne	.L373
	leaq	16880(%rsp), %rax
	movl	$1, %ecx
	movl	%ebx, %edx
	leaq	25088(%rsp), %rsi
	movq	%rax, %rdi
	call	reference_constant
	movl	48(%rsp), %r10d
	movzbl	%al, %eax
	cmpl	%r10d, %eax
	jne	.L373
	leaq	16880(%rsp), %rax
	movl	$2, %ecx
	movl	%ebx, %edx
	movq	%rax, %rdi
	leaq	25088(%rsp), %rsi
	call	reference_constant
	movl	64(%rsp), %edi
	movzbl	%al, %eax
	cmpl	%edi, %eax
	jne	.L373
	movq	32(%rsp), %rcx
	leaq	464(%rsp), %rax
	movabsq	$-3750763034362895579, %rdx
	movabsq	$1099511628211, %rsi
	movq	%rax, %rdi
	addq	%rcx, %rdi
	testq	%rcx, %rcx
	je	.L472
	.p2align 5
	.p2align 4
	.p2align 3
.L376:
	movzbl	(%rax), %ecx
	addq	$1, %rax
	xorq	%rcx, %rdx
	imulq	%rsi, %rdx
	cmpq	%rax, %rdi
	jne	.L376
	movq	32(%rsp), %rdi
	leaq	8672(%rsp), %rax
	movabsq	$-3750763034362895579, %rcx
	leaq	(%rax,%rdi), %r8
	movabsq	$1099511628211, %rdi
	.p2align 5
	.p2align 4
	.p2align 3
.L377:
	movzbl	(%rax), %esi
	addq	$1, %rax
	xorq	%rsi, %rcx
	imulq	%rdi, %rcx
	cmpq	%r8, %rax
	jne	.L377
.L375:
	movl	8(%rsp), %eax
	movzbl	%bpl, %edi
	movq	%rcx, 96(%rsp)
	movl	$0, 52(%rsp)
	leal	(%rax,%r12), %esi
	movl	(%rsp), %eax
	movq	%rdx, 104(%rsp)
	movq	%rsi, (%rsp)
	leal	(%rax,%r12), %r8d
	movl	%ebx, 16(%rsp)
	leaq	(%r8,%rdi), %rax
	movq	%r8, 8(%rsp)
	cmpq	%rsi, %rax
	movq	%rdi, 128(%rsp)
	cmovb	%rsi, %rax
	movq	%rax, %r9
	leaq	1(%rax), %rax
	movq	%rax, 120(%rsp)
	movq	%r9, 136(%rsp)
.L400:
	movl	$3, %edx
	movq	%r14, %rsi
	movq	%r15, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L380
	movq	%r14, %rdx
	movl	$165, %esi
	movq	%r15, %rdi
	call	memset
	testl	%r13d, %r13d
	jne	.L379
	movq	40(%rsp), %rbp
	movq	56(%rsp), %rbx
	movl	$3, %edx
	movq	%rbp, %rsi
	movq	%rbx, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L380
	movq	%rbp, %rdx
	movl	$165, %esi
	movq	%rbx, %rdi
	call	memset
	movq	(%rsp), %rax
	addq	$1, %rax
	cmpq	%rax, %r14
	jb	.L384
	movl	52(%rsp), %ebx
	testl	%ebx, %ebx
	je	.L382
	movq	8(%rsp), %rax
	addq	$3, %rax
	cmpl	$1, %ebx
	je	.L473
	leaq	1(%r15), %rbx
	cmpq	%rax, 40(%rsp)
	jb	.L384
	movq	56(%rsp), %rax
	leaq	3(%rax), %rbp
.L385:
	movq	32(%rsp), %r12
	leaq	464(%rsp), %rsi
	movq	%rbx, %rdi
	movq	%r12, %rdx
	call	memcpy
	movq	%r12, %rdx
	leaq	8672(%rsp), %rsi
	movq	%rbp, %rdi
	call	memcpy
	movq	%r12, %rdx
	leaq	464(%rsp), %rsi
	movq	%rbx, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L389
	movq	%r12, %rdx
	leaq	8672(%rsp), %rsi
	movq	%rbp, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L389
	movq	24(%rsp), %rdi
	movq	%r14, %rdx
	movq	%r15, %rsi
	call	memcpy
	movl	$1, %edx
	movq	%r14, %rsi
	movq	%r15, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L393
	testl	%r13d, %r13d
	je	.L474
.L392:
	xorl	%r12d, %r12d
	jmp	.L398
	.p2align 4,,10
	.p2align 3
.L396:
	leaq	1(%r12), %rax
	cmpq	$5, %r12
	je	.L475
	movq	%rax, %r12
.L398:
	movq	(%rsp), %rdx
	movl	16(%rsp), %r9d
	movq	%rbp, %rcx
	movq	%rbx, %rsi
	movq	8(%rsp), %r8
	movl	%r12d, %edi
	call	call_export
	movl	%r12d, %edx
	movl	$2863311531, %esi
	imulq	%rsi, %rdx
	movq	%rax, 416(%rsp,%r12,8)
	shrq	$33, %rdx
	leal	(%rdx,%rdx,2), %ecx
	movl	%r12d, %edx
	subl	%ecx, %edx
	movl	176(%rsp,%rdx,4), %edx
	cmpq	%rdx, %rax
	jne	.L476
	movq	24(%rsp), %rdi
	movq	%r14, %rdx
	movq	%r15, %rsi
	call	memcmp
	testl	%eax, %eax
	jne	.L397
	testl	%r13d, %r13d
	jne	.L396
	movq	40(%rsp), %rdx
	movq	56(%rsp), %rsi
	movq	80(%rsp), %rdi
	call	memcmp
	testl	%eax, %eax
	je	.L396
.L397:
	movl	$.LC25, %edi
	call	fail
	.p2align 4,,10
	.p2align 3
.L475:
	movq	88(%rsp), %rax
	movl	%r13d, %ecx
	movl	$.LC26, %edi
	leaq	1(%rax,%r12), %rax
	movq	%rax, 88(%rsp)
	pushq	96(%rsp)
	.cfi_def_cfa_offset 33368
	pushq	112(%rsp)
	.cfi_def_cfa_offset 33376
	pushq	472(%rsp)
	.cfi_def_cfa_offset 33384
	pushq	472(%rsp)
	.cfi_def_cfa_offset 33392
	pushq	472(%rsp)
	.cfi_def_cfa_offset 33400
	pushq	472(%rsp)
	.cfi_def_cfa_offset 33408
	pushq	472(%rsp)
	.cfi_def_cfa_offset 33416
	pushq	472(%rsp)
	.cfi_def_cfa_offset 33424
	movl	128(%rsp), %eax
	pushq	%rax
	.cfi_def_cfa_offset 33432
	movl	120(%rsp), %eax
	pushq	%rax
	.cfi_def_cfa_offset 33440
	movl	152(%rsp), %eax
	pushq	%rax
	.cfi_def_cfa_offset 33448
	xorl	%eax, %eax
	pushq	96(%rsp)
	.cfi_def_cfa_offset 33456
	movl	148(%rsp), %ebx
	movq	96(%rsp), %r9
	movl	112(%rsp), %r8d
	movl	172(%rsp), %esi
	movl	%ebx, %edx
	call	printf
	movl	%ebx, %eax
	addl	$1, %eax
	movl	%eax, 148(%rsp)
	addq	$96, %rsp
	.cfi_def_cfa_offset 33360
	cmpl	$3, %eax
	jne	.L400
	addl	$1, 76(%rsp)
	movl	76(%rsp), %eax
	cmpl	$1680, %eax
	jne	.L401
	movq	112(%rsp), %rdi
	call	fgetc
	addl	$1, %eax
	jne	.L403
	movq	112(%rsp), %rbx
	movq	%rbx, %rdi
	call	ferror
	testl	%eax, %eax
	jne	.L403
	movq	%rbx, %rdi
	call	fclose
	testl	%eax, %eax
	jne	.L403
	xorl	%r12d, %r12d
.L408:
	xorl	%r13d, %r13d
	testb	$2, %r12b
	cmovne	144(%rsp), %r13
	xorl	%ebp, %ebp
	testb	$1, %r12b
	cmovne	152(%rsp), %rbp
	xorl	%ebx, %ebx
	jmp	.L407
.L439:
	movq	%rax, %rbx
.L407:
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	xorl	%r8d, %r8d
	movl	%ebx, %edi
	movq	%rbp, %rcx
	movq	%r13, %rsi
	call	call_export
	imull	$-1431655765, %ebx, %edx
	movq	%rax, 416(%rsp,%rbx,8)
	cmpl	$-1431655765, %edx
	setb	%dl
	movzbl	%dl, %edx
	cmpq	%rdx, %rax
	jne	.L477
	leaq	1(%rbx), %rax
	cmpq	$5, %rbx
	jne	.L439
	movq	88(%rsp), %rax
	movl	%r12d, %esi
	movl	$.LC29, %edi
	addl	$1, %r12d
	leaq	1(%rax,%rbx), %rax
	movq	%rax, 88(%rsp)
	xorl	%eax, %eax
	pushq	456(%rsp)
	.cfi_def_cfa_offset 33368
	pushq	456(%rsp)
	.cfi_def_cfa_offset 33376
	movq	456(%rsp), %r9
	movq	448(%rsp), %r8
	movq	440(%rsp), %rcx
	movq	432(%rsp), %rdx
	call	printf
	popq	%rdx
	.cfi_def_cfa_offset 33368
	popq	%rcx
	.cfi_def_cfa_offset 33360
	cmpl	$4, %r12d
	jne	.L408
	xorl	%edx, %edx
	xorl	%esi, %esi
	xorl	%edi, %edi
	call	linux_reference___bitmap_subset
	testb	%al, %al
	je	.L409
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	leaq	25088(%rsp), %rsi
	leaq	16880(%rsp), %rdi
	call	reference_constant
	testb	%al, %al
	je	.L409
	xorl	%edx, %edx
	movl	$1, %ecx
	leaq	25088(%rsp), %rsi
	leaq	16880(%rsp), %rdi
	call	reference_constant
	testb	%al, %al
	jne	.L409
	xorl	%edx, %edx
	movl	$2, %ecx
	leaq	25088(%rsp), %rsi
	leaq	16880(%rsp), %rdi
	call	reference_constant
	testb	%al, %al
	je	.L409
	movq	.LC31(%rip), %rax
	leaq	-8(%r15,%r14), %r12
	movq	%r15, %r13
	movl	$-1, 216(%rsp)
	movq	%r12, (%rsp)
	movq	56(%rsp), %r15
	movq	%r14, %r12
	leaq	208(%rsp), %rdx
	movq	%rax, 208(%rsp)
	xorl	%eax, %eax
	movq	40(%rsp), %r14
	movl	%eax, 48(%rsp)
.L411:
	movl	48(%rsp), %eax
	movq	%rdx, 56(%rsp)
	xorl	%ebp, %ebp
	movl	%eax, 52(%rsp)
	leaq	-8(%r14), %rax
	movq	%rax, 64(%rsp)
	jmp	.L418
.L481:
	call	linux_reference___bitmap_equal
.L415:
	cmpb	%al, 16(%rsp)
	jne	.L478
	movq	40(%rsp), %r8
	movl	32(%rsp), %edx
	movl	%ebp, %ecx
	movl	$.LC34, %edi
	movl	52(%rsp), %esi
	xorl	%eax, %eax
	addl	$1, %ebp
	addl	$1, 48(%rsp)
	call	printf
	cmpl	$6, %ebp
	je	.L479
	movl	48(%rsp), %eax
	movl	%eax, 52(%rsp)
.L418:
	movl	$3, %edx
	movq	%r12, %rsi
	movq	%r13, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L380
	movq	%r12, %rdx
	movl	$165, %esi
	movq	%r13, %rdi
	call	memset
	movl	$3, %edx
	movq	%r14, %rsi
	movq	%r15, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L380
	movq	%r14, %rdx
	movl	$165, %esi
	movq	%r15, %rdi
	call	memset
	movq	64(%rsp), %rax
	movq	(%rsp), %rdi
	xorl	%esi, %esi
	movl	$8, %edx
	addq	%r15, %rax
	movq	%rax, %rbx
	movq	%rax, 8(%rsp)
	call	memset
	movq	%rbx, %rdi
	movl	$8, %edx
	xorl	%esi, %esi
	call	memset
	movq	(%rsp), %rax
	movl	%ebp, %ebx
	movb	$1, (%rax)
	movl	$2863311531, %eax
	imulq	%rax, %rbx
	shrq	$33, %rbx
	leal	(%rbx,%rbx,2), %eax
	movl	%ebp, %ebx
	subl	%eax, %ebx
	cmpl	$1, %ebx
	jne	.L412
	movq	8(%rsp), %rax
	movb	$1, (%rax)
.L412:
	movq	24(%rsp), %rdi
	movq	%r12, %rdx
	movq	%r13, %rsi
	call	memcpy
	movl	$1, %edx
	movq	%r12, %rsi
	movq	%r13, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L393
	movq	80(%rsp), %rdi
	movq	%r14, %rdx
	movq	%r15, %rsi
	call	memcpy
	movl	$1, %edx
	movq	%r14, %rsi
	movq	%r15, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L393
	movq	56(%rsp), %rdi
	movq	(%rsp), %rsi
	cmpl	$1, %ebx
	movl	$8, %r8d
	movq	8(%rsp), %rcx
	movl	$8, %edx
	sete	16(%rsp)
	movl	(%rdi), %edi
	movl	%edi, 32(%rsp)
	movl	%edi, %r9d
	movl	%ebp, %edi
	call	call_export
	addq	$1, 88(%rsp)
	movq	%rax, 40(%rsp)
	movq	%rax, %rsi
	movzbl	16(%rsp), %eax
	cmpq	%rsi, %rax
	jne	.L480
	movq	24(%rsp), %rdi
	movq	%r12, %rdx
	movq	%r13, %rsi
	call	memcmp
	testl	%eax, %eax
	jne	.L397
	movq	80(%rsp), %rdi
	movq	%r14, %rdx
	movq	%r15, %rsi
	call	memcmp
	testl	%eax, %eax
	jne	.L397
	movl	32(%rsp), %edx
	movq	8(%rsp), %rsi
	movq	(%rsp), %rdi
	testl	%ebx, %ebx
	je	.L481
	cmpl	$1, %ebx
	je	.L482
	call	linux_reference___bitmap_subset
	jmp	.L415
	.p2align 4,,10
	.p2align 3
.L379:
	movq	120(%rsp), %rax
	cmpq	%rax, %r14
	jb	.L384
	movl	52(%rsp), %ecx
	movq	%r15, %rbx
	testl	%ecx, %ecx
	je	.L387
	movq	136(%rsp), %rbx
	movq	%r14, %rax
	subq	%rbx, %rax
	leaq	1(%r15), %rbx
	addq	%r15, %rax
	cmpl	$1, %ecx
	cmove	%rax, %rbx
.L387:
	movq	128(%rsp), %rax
	leaq	(%rbx,%rax), %rbp
	jmp	.L385
	.p2align 4,,10
	.p2align 3
.L474:
	movq	56(%rsp), %r12
	movq	40(%rsp), %rdx
	movq	80(%rsp), %rdi
	movq	%r12, %rsi
	call	memcpy
	movq	40(%rsp), %rsi
	movl	$1, %edx
	movq	%r12, %rdi
	call	mprotect
	testl	%eax, %eax
	je	.L392
.L393:
	movl	$.LC23, %edi
	call	fail
	.p2align 4,,10
	.p2align 3
.L382:
	movq	8(%rsp), %rbx
	movq	40(%rsp), %rbp
	leaq	3(%rbx), %rax
	cmpq	%rax, %rbp
	jb	.L384
	movq	56(%rsp), %rax
	subq	%rbx, %rbp
	movq	%r15, %rbx
	addq	%rax, %rbp
	jmp	.L385
	.p2align 4,,10
	.p2align 3
.L471:
	movq	32(%rsp), %rdx
	leaq	8672(%rsp), %rsi
	leaq	464(%rsp), %rdi
	call	memcmp
	testl	%eax, %eax
	je	.L372
.L371:
	movl	$.LC18, %edi
	call	fail
	.p2align 4,,10
	.p2align 3
.L473:
	movq	(%rsp), %rcx
	movq	%r14, %rbx
	subq	%rcx, %rbx
	addq	%r15, %rbx
	cmpq	%rax, 40(%rsp)
	jb	.L384
	movq	56(%rsp), %rbp
	jmp	.L385
.L433:
	xorl	%r9d, %r9d
	movl	$1, %r10d
	movl	$1, %r8d
	jmp	.L367
.L472:
	movq	%rdx, %rcx
	jmp	.L375
.L434:
	movl	%eax, %ebp
	jmp	.L372
.L482:
	call	linux_reference___bitmap_intersects
	jmp	.L415
.L479:
	movq	56(%rsp), %rdx
	leaq	220(%rsp), %rax
	addq	$4, %rdx
	cmpq	%rax, %rdx
	jne	.L411
	movl	$3, %edx
	movq	%r12, %rsi
	movq	%r13, %rdi
	movq	%r12, %r14
	movq	%r13, %r15
	call	mprotect
	testl	%eax, %eax
	jne	.L380
	movq	%r12, %rdx
	movl	$165, %esi
	movq	%r13, %rdi
	call	memset
	xorl	%esi, %esi
	movl	$16, %edx
	movq	%r13, %rdi
	call	memset
	movq	24(%rsp), %rdi
	movq	%r12, %rdx
	movq	%r13, %rsi
	call	memcpy
	movl	$1, %edx
	movq	%r12, %rsi
	movq	%r13, %rdi
	call	mprotect
	testl	%eax, %eax
	jne	.L393
	movq	.LC35(%rip), %rax
	movq	%r15, %r12
	xorl	%r13d, %r13d
	movl	$65, 232(%rsp)
	leaq	224(%rsp), %rbp
	movq	%r14, %r15
	movq	%rax, 224(%rsp)
.L423:
	movl	0(%rbp), %edi
	movq	%rbp, 40(%rsp)
	xorl	%r14d, %r14d
	movl	%edi, 8(%rsp)
	addq	$63, %rdi
	shrq	$6, %rdi
	salq	$3, %rdi
	leaq	-1(%rdi), %r8
.L420:
	testb	%r14b, %r14b
	movq	%rdi, %rax
	movq	%rdi, 16(%rsp)
	movq	%r8, %rbp
	cmovne	%r8, %rax
	movq	%r8, 32(%rsp)
	cmovne	%rdi, %rbp
	xorl	%ebx, %ebx
	movq	%rax, (%rsp)
	.p2align 4
	.p2align 3
.L421:
	subq	$8, %rsp
	.cfi_def_cfa_offset 33368
	movl	%r13d, %edi
	xorl	%r8d, %r8d
	movl	%r14d, %edx
	pushq	8(%rsp)
	.cfi_def_cfa_offset 33376
	movq	%r12, %r9
	movl	%ebx, %ecx
	addl	$1, %r13d
	pushq	%r12
	.cfi_def_cfa_offset 33384
	pushq	%rbp
	.cfi_def_cfa_offset 33392
	movl	40(%rsp), %esi
	call	expect_short_trap
	movq	56(%rsp), %rdi
	movq	%r15, %rdx
	movq	%r12, %rsi
	addq	$32, %rsp
	.cfi_def_cfa_offset 33360
	call	memcmp
	testl	%eax, %eax
	jne	.L397
	addl	$1, %ebx
	cmpl	$6, %ebx
	jne	.L421
	leal	1(%r14), %eax
	movq	16(%rsp), %rdi
	movq	32(%rsp), %r8
	movl	$1, %r14d
	cmpl	$2, %eax
	jne	.L420
	movq	40(%rsp), %rbp
	leaq	236(%rsp), %rax
	addq	$4, %rbp
	cmpq	%rbp, %rax
	jne	.L423
	movq	%r15, %r14
	movq	24(%rsp), %rbp
	movl	%r13d, %edi
	movq	%r12, %r15
	xorl	%ebx, %ebx
	movq	%r14, %r13
.L424:
	xorl	%r12d, %r12d
	movq	%rbp, %r14
	jmp	.L426
.L484:
	movq	144(%rsp), %r9
	movq	%r15, %rdx
	movl	$8, %ecx
	xorl	%eax, %eax
.L425:
	subq	$8, %rsp
	.cfi_def_cfa_offset 33368
	movl	$1, %esi
	leal	1(%rdi), %ebp
	movl	$1, %r8d
	pushq	%rcx
	.cfi_def_cfa_offset 33376
	movl	%r12d, %ecx
	pushq	%rdx
	.cfi_def_cfa_offset 33384
	movl	%ebx, %edx
	pushq	%rax
	.cfi_def_cfa_offset 33392
	call	expect_short_trap
	addq	$32, %rsp
	.cfi_def_cfa_offset 33360
	movq	%r13, %rdx
	movq	%r15, %rsi
	movq	%r14, %rdi
	call	memcmp
	testl	%eax, %eax
	jne	.L397
	addl	$1, %r12d
	cmpl	$6, %r12d
	je	.L483
	movl	%ebp, %edi
.L426:
	cmpl	$1, %ebx
	jne	.L484
	movq	144(%rsp), %rdx
	movq	%r15, %r9
	xorl	%ecx, %ecx
	movl	$8, %eax
	jmp	.L425
.L483:
	movq	%r14, %rax
	movl	%ebp, %r14d
	movq	%rax, %rbp
	leal	1(%rbx), %eax
	movl	$1, %ebx
	cmpl	$2, %eax
	je	.L427
	movl	%r14d, %edi
	jmp	.L424
.L427:
	cmpq	$30282, 88(%rsp)
	setne	%al
	cmpl	$18, 48(%rsp)
	setne	%dl
	orb	%dl, %al
	jne	.L443
	cmpl	$48, %r14d
	jne	.L443
	movl	$30282, %esi
	movl	$30330, %edx
	movl	$.LC37, %edi
	xorl	%eax, %eax
	call	printf
	movq	24(%rsp), %rdi
	call	free
	movq	80(%rsp), %rdi
	call	free
	movq	352(%rsp), %rsi
	movq	144(%rsp), %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L431
	movq	400(%rsp), %rsi
	movq	152(%rsp), %rdi
	call	munmap
	testl	%eax, %eax
	jne	.L431
	movq	stdout(%rip), %rdi
	call	fflush
	testl	%eax, %eax
	jne	.L431
	addq	$33304, %rsp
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
.L476:
	.cfi_restore_state
	movl	$.LC24, %edi
	call	fail
.L373:
	movl	$.LC19, %edi
	call	fail
.L364:
	movl	$.LC16, %edi
	call	fail
.L380:
	movl	$.LC20, %edi
	call	fail
.L384:
	movl	$.LC21, %edi
	call	fail
.L389:
	movl	$.LC22, %edi
	call	fail
.L470:
	movl	$.LC17, %edi
	call	fail
.L362:
	movl	$.LC10, %edi
	call	fail
.L469:
	movl	$.LC9, %edi
	call	fail
.L468:
	movl	$.LC7, %edi
	call	fail
.L403:
	movl	$.LC27, %edi
	call	fail
.L360:
	movl	$.LC13, %edi
	call	fail
.L443:
	movl	$.LC36, %edi
	call	fail
.L431:
	movl	$.LC38, %edi
	call	fail
.L478:
	movl	$.LC33, %edi
	call	fail
.L477:
	movl	$.LC28, %edi
	call	fail
.L409:
	movl	$.LC30, %edi
	call	fail
.L480:
	movl	$.LC32, %edi
	call	fail
.L358:
	movl	$.LC12, %edi
	call	fail
	.cfi_endproc
.LFE41:
	.size	main, .-main
	.section	.rodata.cst8,"aM",@progbits,8
	.align 8
.LC15:
	.long	0
	.long	1
	.align 8
.LC31:
	.long	65
	.long	129
	.align 8
.LC35:
	.long	1
	.long	64
	.ident	"GCC: (Debian 14.2.0-19) 14.2.0"
	.section	.note.GNU-stack,"",@progbits
