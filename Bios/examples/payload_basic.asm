; BIOS Foundation Payload
; 16-bit x86 real-mode code that runs during BIOS POST/boot
;
; This demonstrates:
;   - Video mode initialization
;   - Display output via INT 10h
;   - Interrupt hooking (INT 13h)
;   - System information display
;   - Safe return to BIOS
;
; Compile with NASM:
;   nasm -f bin -o payload_basic.bin payload_basic.asm
;
; Use with biospatch.py:
;   python biospatch.py bios.bin payload_basic.bin -o patched_bios.bin

[bits 16]
[org 0x0000]  ; Relocated; actual address depends on injection point

section .text

; ============================================================
; Entry point - called from BIOS POST via far jump
; CS may be 0xF000 or whatever segment our code lives in
; ============================================================
entry:
    ; Save all registers
    pushf
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push ds
    push es

    ; Set up data segment
    push cs
    pop ds

    ; ============================================================
    ; Step 1: Set video mode 80x25 text
    ; ============================================================
    mov ax, 0x0003   ; AH=00h (set mode), AL=03h (80x25 text)
    int 0x10

    ; ============================================================
    ; Step 2: Display banner
    ; ============================================================
    mov si, msg_banner
    call print_string

    ; ============================================================
    ; Step 3: Get and display BIOS info
    ; ============================================================
    mov si, msg_bios_info
    call print_string

    ; Get BIOS date from F000:FFF5
    mov ax, 0xF000
    mov es, ax
    mov si, 0xFFF5
    call print_string

    ; Newline
    mov si, msg_newline
    call print_string

    ; Get BIOS manufacturer string from F000:FF00 (sometimes)
    mov si, msg_mem_info
    call print_string

    ; ============================================================
    ; Step 4: Get memory size via INT 12h
    ; ============================================================
    int 0x12          ; AX = conventional memory in KB
    push ax

    ; Print "Conventional memory: "
    mov si, msg_mem_conv
    call print_string

    pop ax
    call print_hex_word
    mov si, msg_kb
    call print_string

    ; ============================================================
    ; Step 5: Hook INT 13h (disk) as example BIOS extension
    ; ============================================================
    ; Save original INT 13h vector
    xor ax, ax
    mov es, ax
    mov ax, [es:0x4C]    ; INT 13h offset
    mov [original_int13_off], ax
    mov ax, [es:0x4E]    ; INT 13h segment
    mov [original_int13_seg], ax

    ; Install our hook
    cli
    mov word [es:0x4C], int13_handler
    mov [es:0x4E], cs
    sti

    mov si, msg_int13_hooked
    call print_string

    ; ============================================================
    ; Step 6: Done - display final message and clean up
    ; ============================================================
    mov si, msg_done
    call print_string

    ; Wait for keypress (optional)
    ; mov ax, 0x0000   ; Wait for key
    ; int 0x16

    ; Restore registers
    pop es
    pop ds
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    popf

    ; Return to BIOS (far return)
    retf

; ============================================================
; INT 13h hook - intercepts disk operations
; Demonstrates how to extend BIOS functionality
; ============================================================
int13_handler:
    ; Check if this is an extended function we want to intercept
    cmp ah, 0x77       ; Custom function: BIOS Foundation
    je .custom_func

    ; Check if we should log disk operations
    cmp ah, 0x02       ; Read sectors
    je .log_and_chain
    cmp ah, 0x03       ; Write sectors
    je .log_and_chain

    ; Chain to original handler for all other functions
    jmp .chain_to_original

.log_and_chain:
    ; Log the disk operation
    pushf
    push ax
    push si
    push ds

    push cs
    pop ds
    mov si, msg_disk_op
    call print_string
    pop ds
    pop si
    pop ax
    popf
    ; Fall through to chain

.chain_to_original:
    ; Jump to original INT 13h
    jmp far [cs:original_int13]

.custom_func:
    ; Custom function 0x77 - return BIOS Foundation signature
    mov ax, 0x4246     ; 'BF' = BIOS Foundation
    mov bx, 0x0001     ; Version 1.0
    iret

; ============================================================
; Print null-terminated string at DS:SI
; Uses INT 10h AH=0Eh (teletype output)
; ============================================================
print_string:
    push ax
    push bx
    push si

    mov ah, 0x0E       ; Teletype output
    xor bx, bx         ; Page 0

.loop:
    lodsb              ; Load byte from DS:SI into AL
    or al, al          ; Null terminator?
    jz .done
    int 0x10
    jmp .loop

.done:
    pop si
    pop bx
    pop ax
    ret

; ============================================================
; Print AX as 4 hex digits
; ============================================================
print_hex_word:
    push ax
    push bx
    push cx

    mov cx, 4          ; 4 hex digits
    mov bx, ax

.loop:
    rol bx, 4          ; Rotate left 4 bits
    mov al, bl
    and al, 0x0F
    cmp al, 0x0A
    jl .digit
    add al, 'A' - 10
    jmp .print

.digit:
    add al, '0'

.print:
    mov ah, 0x0E
    int 0x10
    loop .loop

    pop cx
    pop bx
    pop ax
    ret

; ============================================================
; Data
; ============================================================
section .data

msg_banner:
    db 13, 10
    db '============================================', 13, 10
    db '  BIOS Foundation - Custom Payload v1.0', 13, 10
    db '  Running at POST time', 13, 10
    db '============================================', 13, 10, 0

msg_bios_info:
    db 'BIOS Date: ', 0

msg_newline:
    db 13, 10, 0

msg_mem_info:
    db 'Memory Info:', 13, 10, 0

msg_mem_conv:
    db '  Conventional: ', 0

msg_kb:
    db ' KB', 13, 10, 0

msg_int13_hooked:
    db 'INT 13h hooked - disk operations monitored', 13, 10, 0

msg_disk_op:
    db '[INT 13h] Disk operation intercepted', 13, 10, 0

msg_done:
    db 13, 10
    db 'BIOS Foundation payload complete.', 13, 10
    db 'Returning control to BIOS...', 13, 10, 0

; Storage for original INT 13h vector
original_int13_off:
    dw 0
original_int13_seg:
    dw 0

; Far pointer for chaining
original_int13:
    dd 0

; Pad to desired size (512 bytes for boot sector compat)
times 512 - ($ - $$) db 0x90
