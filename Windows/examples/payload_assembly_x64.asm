;=========================================================================
; Windows Driver Inject - x64 Assembly Payload
;=========================================================================
; Position-independent shellcode for x64.
; Runs at DriverEntry time, then jumps to original entry.
;
; Compile:
;   ml64.exe /c payload_assembly_x64.asm
;   link /NOLOGO /NODEFAULTLIB /NOENTRY /SUBSYSTEM:NATIVE
;         payload_assembly_x64.obj /OUT:payload_x64.bin
;   python driver_inject.py target.sys payload_x64.bin -o patched.sys
;=========================================================================

; Resolve DbgPrintEx address at runtime via PEB
; or simply return STATUS_SUCCESS and chain.

EXTERN DbgPrintEx:PROC

.CODE

;=========================================================================
; PayloadMain - called by injector's trampoline
; On entry: RCX = DriverObject, RDX = RegistryPath
; We need to preserve these and chain to original
;=========================================================================
PayloadMain PROC

    ; Save volatile registers + args
    push rcx
    push rdx
    push r8
    push r9
    sub rsp, 28h            ; shadow space + alignment

    ; --- Your custom code here ---
    ; Example: call DbgPrintEx
    ; lea rcx, [Message]
    ; xor edx, edx            ; Level
    ; xor r8d, r8d            ; Flag
    ; call DbgPrintEx

    ; --- End custom code ---

    add rsp, 28h
    pop r9
    pop r8
    pop rdx
    pop rcx

    ; Jump to original DriverEntry
    ; The injector places the original entry address 
    ; at a known offset in the payload section
    mov rax, qword ptr [OriginalEntry]
    jmp rax

PayloadMain ENDP

;=========================================================================
; Original entry point address (patched by injector)
;=========================================================================
OriginalEntry QWORD 0

;=========================================================================
; Message string
;=========================================================================
Message DB '[BIOS Foundation] Driver injected!', 0Dh, 0Ah, 0

END
