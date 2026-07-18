; BIOS Foundation - Advanced Payload
; Demonstrates:
;   - Real mode memory access
;   - INT 15h memory map
;   - CPU detection (CPUID)
;   - ACPI table scanning
;   - Custom INT hooking with logging
;
; Compile: nasm -f bin -o payload_advanced.bin payload_advanced.asm
; Inject:  python biospatch.py bios.bin payload_advanced.bin -o patched.bin

[bits 16]
[org 0x0000]

entry:
    pushf
    pusha
    push ds
    push es

    push cs
    pop ds

    ; Set video mode
    mov ax, 0x0003
    int 0x10

    ; Banner
    mov si, msg_banner
    call print

    ; ============================================================
    ; 1. Detect CPU
    ; ============================================================
    mov si, msg_cpu
    call print

    pushf
    pop ax
    mov cx, ax
    xor ax, 0x0020     ; Toggle ID bit
    push ax
    popf
    pushf
    pop ax
    push cx
    popf
    cmp ax, cx
    je .cpu_old

    mov si, msg_cpu_cpuid
    call print
    jmp .cpu_done

.cpu_old:
    mov si, msg_cpu_old
    call print

.cpu_done:
    mov si, msg_newline
    call print

    ; ============================================================
    ; 2. Scan ACPI RSDP
    ; ============================================================
    mov si, msg_acpi
    call print

    mov ax, 0xE000
    mov es, ax
    xor di, di
    mov cx, 0x2000     ; Scan EBDA region (E000h-FFFFh)

.acpi_scan:
    cmp dword [es:di], 'RSD '
    je .found_rsdp
    cmp dword [es:di], 'RSP'  ; ACPI 2.0
    je .found_rsdp
    inc di
    loop .acpi_scan

    mov si, msg_not_found
    call print
    jmp .acpi_done

.found_rsdp:
    mov si, msg_found
    call print
    mov ax, di
    call print_hex
    mov si, msg_newline
    call print

    ; Check ACPI version
    mov al, [es:di + 15]  ; Revision
    test al, al
    jz .acpi_v1
    mov si, msg_acpi_v2
    call print
    jmp .acpi_done

.acpi_v1:
    mov si, msg_acpi_v1_detected
    call print

.acpi_done:

    ; ============================================================
    ; 3. Get extended memory info via INT 15h E820h
    ; ============================================================
    mov si, msg_memory
    call print

    xor ebx, ebx
    mov di, 0x0600     ; Buffer at 0x0600
    mov es, bx
    mov cx, 0

.e820_loop:
    mov eax, 0xE820
    mov ecx, 24
    mov edx, 0x534D4150  ; 'SMAP'
    int 0x15
    jc .e820_done

    inc cx
    cmp ebx, 0
    jne .e820_loop

.e820_done:
    mov ax, cx
    call print_dec
    mov si, msg_e820_entries
    call print

    ; ============================================================
    ; 4. Point out key memory locations
    ; ============================================================
    mov si, msg_mem_map
    call print

    mov si, msg_mem_ivt
    call print
    mov si, msg_mem_bda
    call print
    mov si, msg_mem_ebda
    call print
    mov si, msg_mem_video
    call print
    mov si, msg_mem_bios
    call print

    ; ============================================================
    ; 5. Demonstrate INT hooking
    ; ============================================================
    mov si, msg_hook
    call print

    ; Save original INT 16h (keyboard)
    xor ax, ax
    mov es, ax
    mov ax, [es:0x58]      ; INT 16h offset
    mov [orig_int16_off], ax
    mov ax, [es:0x5A]      ; INT 16h segment
    mov [orig_int16_seg], ax

    ; Install our hook
    cli
    mov word [es:0x58], int16_handler
    mov [es:0x5A], cs
    sti

    ; Hook INT 15h for memory functions
    mov ax, [es:0x54]
    mov [orig_int15_off], ax
    mov ax, [es:0x56]
    mov [orig_int15_seg], ax

    cli
    mov word [es:0x54], int15_handler
    mov [es:0x56], cs
    sti

    mov si, msg_hook_done
    call print

    ; ============================================================
    ; Done
    ; ============================================================
    mov si, msg_done
    call print

    pop es
    pop ds
    popa
    popf
    retf

; ============================================================
; INT 16h hook - keyboard intercept
; ============================================================
int16_handler:
    sti
    pushf
    call dword [cs:orig_int16]  ; Chain to original
    retf 2

; ============================================================
; INT 15h hook - system functions
; ============================================================
int15_handler:
    cmp ah, 0x88       ; Extended memory size
    jne .chain
    ; Could modify memory size returned
.chain:
    jmp far [cs:orig_int15]

; ============================================================
; Print null-terminated string
; ============================================================
print:
    push ax
    push bx
    push si
    mov ah, 0x0E
    xor bx, bx
.l:
    lodsb
    or al, al
    jz .d
    int 0x10
    jmp .l
.d:
    pop si
    pop bx
    pop ax
    ret

; ============================================================
; Print AX as hex word
; ============================================================
print_hex:
    push ax
    push bx
    push cx
    mov cx, 4
    mov bx, ax
.l:
    rol bx, 4
    mov al, bl
    and al, 0x0F
    cmp al, 0x0A
    jl .dig
    add al, 'A' - 10
    jmp .pr
.dig:
    add al, '0'
.pr:
    mov ah, 0x0E
    int 0x10
    loop .l
    pop cx
    pop bx
    pop ax
    ret

; ============================================================
; Print AX as decimal
; ============================================================
print_dec:
    push ax
    push bx
    push cx
    push dx

    xor cx, cx
    mov bx, 10

.div_loop:
    xor dx, dx
    div bx
    push dx
    inc cx
    test ax, ax
    jnz .div_loop

.print_loop:
    pop ax
    add al, '0'
    mov ah, 0x0E
    int 0x10
    loop .print_loop

    pop dx
    pop cx
    pop bx
    pop ax
    ret

; ============================================================
; Data
; ============================================================
msg_banner:
    db 13, 10
    db 'BIOS Foundation - Advanced Payload', 13, 10
    db '---------------------------------', 13, 10, 0

msg_cpu:       db 'CPU:     ', 0
msg_cpu_cpuid: db 'Supports CPUID', 0
msg_cpu_old:   db 'Pre-486 (no CPUID)', 0

msg_acpi:   db 'ACPI:    ', 0
msg_found:  db 'Found RSDP at 0x', 0
msg_not_found: db 'Not found in EBDA region', 0
msg_acpi_v1_detected: db ' (ACPI v1.0)', 0
msg_acpi_v2: db ' (ACPI v2.0+)', 0

msg_memory: db 'Memory:  ', 0
msg_e820_entries: db ' E820 entries', 13, 10, 0

msg_mem_map:
    db 13, 10
    db 'Memory Map:', 13, 10, 0
msg_mem_ivt:   db '  0000-03FF: Interrupt Vector Table (IVT)', 13, 10, 0
msg_mem_bda:   db '  0400-04FF: BIOS Data Area (BDA)', 13, 10, 0
msg_mem_ebda:  db '  0500-9FFF: Extended BIOS Data Area (EBDA)', 13, 10, 0
msg_mem_video: db '  A000-BFFF: Video memory', 13, 10, 0
msg_mem_bios:  db '  F000-FFFF: System BIOS ROM', 13, 10, 0

msg_hook:
    db 13, 10
    db 'Installing BIOS hooks:', 13, 10, 0
msg_hook_done:
    db '  INT 16h (keyboard) - intercepted', 13, 10
    db '  INT 15h (system)   - intercepted', 13, 10, 0

msg_newline: db 13, 10, 0
msg_done:
    db 13, 10
    db 'Advanced payload complete - hooks active.', 13, 10, 0

; Original vectors
orig_int16_off: dw 0
orig_int16_seg: dw 0
orig_int15_off: dw 0
orig_int15_seg: dw 0

; Far pointers for chaining
orig_int16: dd 0
orig_int15: dd 0

times 512 - ($ - $$) db 0x90
