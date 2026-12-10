    .intel_syntax noprefix
    .text

#ifdef indirect
    .data
    .globl sl_gadget_indirect
    .align 8
sl_gadget_indirect:
    .quad ss_inline_syscall

    .text

ss_inline_syscall:
    syscall
    ret
#endif

    .globl sl_NtAllocateVirtualMemory
sl_NtAllocateVirtualMemory:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtAllocateVirtualMemory]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtProtectVirtualMemory
sl_NtProtectVirtualMemory:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtProtectVirtualMemory]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtCreateThreadEx
sl_NtCreateThreadEx:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtCreateThreadEx]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtFreeVirtualMemory
sl_NtFreeVirtualMemory:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtFreeVirtualMemory]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtCreateFile
sl_NtCreateFile:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtCreateFile]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtReadFile
sl_NtReadFile:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtReadFile]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtCreateSection
sl_NtCreateSection:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtCreateSection]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtMapViewOfSection
sl_NtMapViewOfSection:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtMapViewOfSection]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtUnmapViewOfSection
sl_NtUnmapViewOfSection:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtUnmapViewOfSection]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtQueueApcThread
sl_NtQueueApcThread:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtQueueApcThread]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtResumeThread
sl_NtResumeThread:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtResumeThread]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtTestAlert
sl_NtTestAlert:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtTestAlert]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtQuerySystemInformation
sl_NtQuerySystemInformation:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtQuerySystemInformation]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtOpenProcess
sl_NtOpenProcess:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtOpenProcess]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtWriteVirtualMemory
sl_NtWriteVirtualMemory:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtWriteVirtualMemory]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif

    .globl sl_NtCreateUserProcess
sl_NtCreateUserProcess:
    mov  r10, rcx
    mov  eax, DWORD PTR [rip + ssn_NtCreateUserProcess]
#ifdef indirect
    jmp  QWORD PTR [rip + sl_gadget_indirect]
#else
    syscall
    ret
#endif
