/* TEST FIXTURE ONLY: hand-written stack-analysis input; never executed.
 * Not the HIA owner implementation or native-owner qualification. */
.text
.type fixture_inner,@function
fixture_inner:
 pushq %rbp
 movq %rsp,%rbp
 subq $1024,%rsp
 movq (%rsp),%rax
 lock cmpxchgq %rcx,(%rdx)
 lock cmpxchgq %rcx,(%rdx)
 leave
 ret
.size fixture_inner,.-fixture_inner
.global f0
.type f0,@function
f0:
 pushq %rbp
 movq %rsp,%rbp
 subq $64,%rsp
 call fixture_inner
 leave
 ret
.size f0,.-f0
.global f1
.type f1,@function
f1:
 pushq %rbp
 movq %rsp,%rbp
 subq $64,%rsp
 call fixture_inner
 leave
 ret
.size f1,.-f1
.global f2
.type f2,@function
f2:
 pushq %rbp
 movq %rsp,%rbp
 subq $64,%rsp
 call fixture_inner
 leave
 ret
.size f2,.-f2
.global f3
.type f3,@function
f3:
 pushq %rbp
 movq %rsp,%rbp
 subq $64,%rsp
 call fixture_inner
 leave
 ret
.size f3,.-f3
.global f4
.type f4,@function
f4:
 pushq %rbp
 movq %rsp,%rbp
 subq $64,%rsp
 call fixture_inner
 leave
 ret
.size f4,.-f4
.global f17
.type f17,@function
f17:
 pushq %rbp
 movq %rsp,%rbp
 subq $64,%rsp
 call fixture_inner
 leave
 ret
.size f17,.-f17
.global f19
.type f19,@function
f19:
 pushq %rbp
 movq %rsp,%rbp
 subq $144,%rsp
 call fixture_inner
 leave
 ret
.size f19,.-f19
.global f21
.type f21,@function
f21:
 pushq %rbp
 movq %rsp,%rbp
 subq $112,%rsp
 call fixture_inner
 leave
 ret
.size f21,.-f21
.global f22
.type f22,@function
f22:
 pushq %rbp
 movq %rsp,%rbp
 subq $64,%rsp
 call fixture_inner
 leave
 ret
.size f22,.-f22
.global f25
.type f25,@function
f25:
 pushq %rbp
 movq %rsp,%rbp
 subq $64,%rsp
 call fixture_inner
 leave
 ret
.size f25,.-f25
.global f26
.type f26,@function
f26:
 pushq %rbp
 movq %rsp,%rbp
 subq $128,%rsp
 call fixture_inner
 leave
 ret
.size f26,.-f26
.global f27
.type f27,@function
f27:
 pushq %rbp
 movq %rsp,%rbp
 subq $144,%rsp
 call fixture_inner
 leave
 ret
.size f27,.-f27
.section .note.GNU-stack,"",@progbits
