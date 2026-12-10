    .intel_syntax noprefix

#ifdef stackspoof

    .globl ss_spoof_chain

    .text
    .globl ss_spoof_call
    .p2align 4
ss_spoof_call:

    push rsi
    push r12
    push rbp
    mov  rbp, rsp
    mov  rsi, rcx
    mov  r10, QWORD PTR [rbp+0x50]

    mov  rcx, r10
    and  rcx, 1
    test rcx, rcx
    jz   2f
    push 0
2:

    test r10, r10
    jz   4f
    mov  r12, QWORD PTR [rbp+0x48]
    mov  rcx, r10
3:  sub  rcx, 1
    push QWORD PTR [r12 + rcx*8]
    test rcx, rcx
    jnz  3b

4:  lea  rax, [rip+ss_spoof_chain]
    mov  r12, 5
5:  push QWORD PTR [rax + r12*8 - 8]
    sub  r12, 1
    jnz  5b

    mov  rcx, rdx
    mov  rdx, r8
    mov  r8, r9
    mov  r9, QWORD PTR [rbp+0x40]
    jmp  rsi

    .globl ss_spoof_cont
ss_spoof_cont:
    lea  rsp, [rbp]
    pop  rbp
    pop  r12
    pop  rsi
    ret

#endif
