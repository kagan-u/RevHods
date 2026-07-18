; BIOS Foundation - Minimal Payload
; The absolute minimal payload that:
;   1. Displays a message on screen
;   2. Returns control to BIOS
;
; Compile: nasm -f bin -o payload_minimal.bin payload_minimal.asm
; Inject:  python biospatch.py bios.bin payload_minimal.bin -o patched.bin

[bits 16]
[org 0x0000]

entry:
    pushf
    push ax
    push si
    push ds

    push cs
    pop ds

    ; Set video mode 3 (80x25 text)
    mov ax, 0x0003
    int 0x10

    ; Display message
    mov si, msg
    mov ah, 0x0E
    xor bx, bx
.loop:
    lodsb
    or al, al
    jz .done
    int 0x10
    jmp .loop
.done:

    pop ds
    pop si
    pop ax
    popf
    retf

msg: db 'BIOS Foundation: Custom code injected!', 13, 10, 0

times 512 - ($ - $$) db 0x90
