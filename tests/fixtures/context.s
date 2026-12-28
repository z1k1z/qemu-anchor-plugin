# Synthetic user-space loader for both 32- and 64-bit x86. Three images run
# the same four-byte marker at RVA 0x1000. The first is host.exe. The others
# are demo.dll at two bases on two different threads in the same process.
.section .text
.set crypto_copies,1
.ifdef CRYPTO_SPACES
    .set CRYPTO_ROUND,1
    .set crypto_copies,4
.endif
.ifdef CRYPTO_RENAME
    .set CRYPTO_ROUND,1
    .set crypto_copies,4
.endif
.ifdef CRYPTO_HOT
    .set CRYPTO_ROUND,1
    .set crypto_copies,8
.endif
.code16
.global _start
_start:
    cli
    xor %ax,%ax
    mov %ax,%ds
    mov %ax,%ss
    mov $0x8000,%sp
    lgdt %cs:(gdt_desc - _start)
    mov %cr0,%eax
    or $1,%eax
    mov %eax,%cr0
    ljmpl $0x08, $protected
.balign 8
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff # protected code
    .quad 0x00cf92000000ffff # data
    .quad 0x00af9a000000ffff # long mode code
    .quad 0x00cff2000000ffff # user data
    .quad 0x00cffa000000ffff # user code
    .quad 0x00affa000000ffff # user long mode code
    .quad 0x00cff2020000ffff # user FS base 0x20000
gdt_end:
gdt_desc:
    .word gdt_end-gdt-1
    .long gdt
.code32
protected:
    mov $0x10, %eax
    mov %ax, %ds
    mov %ax, %ss
    mov %ax, %es
    cld
    mov $0x1000, %edi
    mov $0xc00, %ecx
    xor %eax,%eax
    rep stosl
    mov $0x1000, %eax
    mov %eax, %cr3
.ifdef LONG_MODE
    movl $0x2007, 0x1000
    # Also map the same physical RAM at 0x7f8000000000 (PML4 slot 255).
    movl $0x2007, 0x17f8
    movl $0x3007, 0x2000
    movl $0x87, 0x3000
    mov $0x20,%eax
    mov %eax,%cr4
    mov $0xc0000080,%ecx
    rdmsr
    or $0x100,%eax
    wrmsr
    mov %cr0,%eax
    or $0x80000000,%eax
    mov %eax,%cr0
    ljmp $0x18,$long_mode
.code64
long_mode:
    .ifdef MANY_TIDS
    mov $0xc0000102,%ecx # exercise the KERNEL_GS_BASE fallback
    .else
    mov $0xc0000101,%ecx
    .endif
    mov $0x20000,%eax
    xor %edx,%edx
    wrmsr
    mov $0x8000,%esp
    .set id_off,0x40
    .set peb_off,0x60
    .set image_off,0x10
    .set ldr_off,0x18
    .set head,0x22010
    .set base_off,0x30
    .set size_off,0x40
    .set name_off,0x58
    .set width,8
    .set magic,0x20b
    .set machine,0x8664
.else
    .set id_off,0x20
    .set peb_off,0x30
    .set image_off,0x08
    .set ldr_off,0x0c
    .set head,0x2200c
    .set base_off,0x18
    .set size_off,0x20
    .set name_off,0x2c
    .set width,4
    .set magic,0x10b
    .set machine,0x14c
.endif
    mov $0x20000, %edi
    mov $0x10000, %ecx
    xor %eax, %eax
    rep stosl
    movl $1234, 0x20000+id_off
    movl $500, 0x20000+id_off+width
    movl $0x21000, 0x20000+peb_off
    movl $0x50000, 0x21000+image_off
    movl $0x22000, 0x21000+ldr_off
    movl $0x23000, head
    movl $0x23000, head+width
    movl $head, 0x23000
    movl $head, 0x23100
    movl $head, 0x23200
    # host.exe and demo.dll, UTF-16LE
    movl $0x006f0068, 0x24000
    movl $0x00740073, 0x24004
    movl $0x0065002e, 0x24008
    movl $0x00650078, 0x2400c
    movl $0x00650064, 0x24100
    movl $0x006f006d, 0x24104
    movl $0x0064002e, 0x24108
    movl $0x006c006c, 0x2410c

.macro image entry,base,name
    movl $\base, \entry+base_off
    movl $0x2000, \entry+size_off
    movl $0x00120010, \entry+name_off
    movl $\name, \entry+name_off+width
    movw $0x5a4d, \base
    movl $0x80, \base+0x3c
    movl $0x4550, \base+0x80
    movw $machine, \base+0x84
    movw $1, \base+0x86
    movw $0xe0, \base+0x94
    movw $magic, \base+0x98
    movl $0x2000, \base+0xd0
    movw $3, \base+0xdc
    .ifdef CRYPTO_ROUND
    # A short register-only fragment, copied into all three synthetic images.
    mov $round_start,%esi
    mov $\base+0x1000,%edi
    mov $(round_end-round_start),%ecx
    rep movsb
    .else
    movl $0xdb876690, \base+0x1000
    movl $0xc34202c6, \base+0x1004 # movb $0x42,(edx/rdx) then ret
    .endif
    .ifdef LONG_MODE
    # A short loop at RVA 0x1100 fills the history ring in the last DLL.
    movl $0xfc75c9ff, \base+0x1100 # dec ecx / jnz back
    movb $0xc3, \base+0x1104
    .endif
.endm
    image 0x23000,0x50000,0x24000
    image 0x23100,0x30000,0x24100
    image 0x23200,0x40000,0x24100
.ifdef COMPILER_FIXTURE
    # The test PE has no imports or runtime data. Place its unchanged text
    # at host.exe+0x1000 and call the entry with Windows x64 shadow space.
    mov $compiler_text,%esi
    mov $0x51000,%edi
    mov $(compiler_end-compiler_text),%ecx
    rep movsb
    mov $(0x51000+ENTRY_OFF),%eax
    sub $32,%rsp
    call *%rax
    add $32,%rsp
    out %al,$0xf4
    hlt
.endif
.ifdef CRYPTO_SPACES
    # Same instruction addresses, two page-table roots. Returning to the
    # first root must not create another finding for the same code.
    mov $0x1000,%esi
    mov $0x4000,%edi
    mov $1024,%ecx
    rep movsl
    .macro round_at root
    mov $\root,%eax
    .ifdef LONG_MODE
    mov %rax,%cr3
    mov $0x51000,%eax
    call *%rax
    .else
    mov %eax,%cr3
    mov $0x51000,%eax
    call *%eax
    .endif
    .endm
    round_at 0x1000
    round_at 0x4000
    round_at 0x1000
    # Equivalent rotation, different bytes. QEMU must retranslate the TB.
    mov $other_rotation,%esi
    mov $(0x51000+last_rotation-round_start),%edi
    mov $(round_end-last_rotation),%ecx
    rep movsb
    round_at 0x1000
    round_at 0x1000
    jmp done
.endif
.ifdef LONG_MODE
    movl $0x7f80, 0x23200+base_off+4
.endif

    mov $0x23,%eax
    mov %ax,%ds
    mov %ax,%es
.ifdef LONG_MODE
    pushq $0x23
    pushq $0x9000
    pushq $0x3002
    pushq $0x33
    pushq $user
    iretq
.else
    mov $0x3b,%eax
    mov %ax,%fs
    pushl $0x23
    pushl $0x9000
    pushl $0x3002
    pushl $0x2b
    pushl $user
    iret
.endif

user:
    .ifdef MAP_HOT
    # Two PCs in host.exe for a full-system throughput benchmark.
    # dec ecx / jnz -4 / ret, identical encoding in both modes.
    movl $0xfc75c9ff, 0x51000
    movb $0xc3, 0x51004
    mov $2000000,%ecx
    mov $0x51000,%eax
    .ifdef LONG_MODE
    call *%rax
    .else
    call *%eax
    .endif
    jmp done
    .endif
    .ifdef MAP_AMBIGUOUS
    .set MAP_EARLY,1
    .endif
    .ifdef MAP_OTHER_PID
    .set MAP_EARLY,1
    .endif
    .ifdef MAP_EARLY
    # Visit a PE before the loader links it, then a different PC in that
    # image. Conflicting process or image identity forbids a late label.
    .macro map_visit address
    movb $0xc3, \address
    mov $\address, %eax
    .ifdef LONG_MODE
    call *%rax
    .else
    call *%eax
    .endif
    .endm
    map_visit 0x31010
    .ifdef MAP_OTHER_PID
    movl $1235, 0x20000+id_off
    .endif
    movl $0x23100, 0x23000
    movl $0x23100, head+width
    map_visit 0x31020
    .ifdef MAP_AMBIGUOUS
    movl $0x00650072, 0x24100
    map_visit 0x31030
    .endif
    jmp done
    .endif
    mov $0x29000, %edx
    mov $0x51000, %eax
    .ifdef CRYPTO_RENAME
    movl $0x23100, 0x23000
    movl $0x23100, head+width
    .macro round_visit
    mov $0x31000,%eax
    .ifdef LONG_MODE
    call *%rax
    .else
    call *%eax
    .endif
    .endm
    # First the process name, then the module name fails the filter.
    # The third visit must become visible in the very same CR3 and TB.
    movw $0x0070, 0x24000
    round_visit
    movw $0x0068, 0x24000
    movw $0x0072, 0x24100
    movl $501, 0x20000+id_off+width
    round_visit
    movw $0x0064, 0x24100
    movl $502, 0x20000+id_off+width
    round_visit
    jmp done
    .endif
    .ifdef CRYPTO_HOT
    movl $0x23100, 0x23000
    movl $0x23100, head+width
    mov $125000,%ebp
hot_block:
    mov $0x31000,%eax
    .ifdef LONG_MODE
    call *%rax
    .else
    call *%eax
    .endif
    dec %ebp
    jnz hot_block
    jmp done
    .endif
    .ifdef MANY_MODULES
    # Put 384 entries in *descending* address order between host and demo.
    # The last entry remains linked when the entire middle segment goes away.
    mov $0x60000,%edi
    mov $0x6000,%ecx             # 384 entries of 256 bytes, in dwords
    xor %eax,%eax
    rep stosl
    mov $0x60000,%edi
    mov $0x800000,%ebx
    mov $384,%ecx
1:
    lea 0x100(%edi),%eax
    mov %eax,(%edi)
    mov %ebx,base_off(%edi)
    movl $0x2000,size_off(%edi)
    movl $0x00120010,name_off(%edi)
    movl $0x24000,name_off+width(%edi)
    sub $0x2000,%ebx
    mov %eax,%edi
    loop 1b
    movl $0x23100,-0x100(%edi)
    movl $0x60000,0x23000
    movl $0x23200,0x23100
    movl $0x23200,head+width
    mov $0x31000,%eax
    .macro twice
    .ifdef LONG_MODE
    call *%rax
    call *%rax
    .else
    call *%eax
    call *%eax
    .endif
    .endm
    twice
    movl $0x23200,0x23000
    twice
    movl $0x60000,0x23000
    twice
    jmp done
    .endif
    .ifdef MUTATE_LIST
    # Keep both ends of the list and the address space unchanged. Only the
    # middle entry or its contents change. Detached nodes remain readable.
    movl $0x23100, 0x23000
    movl $0x23200, 0x23100
    movl $0x23200, head+width
    movl $0x60000, 0x23200+base_off
    mov $0x31000, %eax
    .macro visit
    .ifdef LONG_MODE
    call *%rax
    .else
    call *%eax
    .endif
    .endm
    visit
    movl $0x00650072, 0x24100       # remo.dll instead of demo.dll
    visit
    movl $0x00650064, 0x24100
    movl $0x40000, 0x23100+base_off
    mov $0x41000, %eax
    visit
    movl $0x23200, 0x23000          # unlink the middle node
    visit
    movl $0x23100, 0x23000
    visit
    movl $0x00140014, 0x23100+name_off  # embedded NUL, invalid base name
    visit
    movl $0, 0x21000+ldr_off        # ClientId still available before Ldr
    movl $777, 0x20000+id_off+width
    visit
    jmp done
    .endif
    .ifdef MANY_TIDS
    movl $1, 0x20000+id_off+width
    mov $4098, %ecx
next_thread:
    call *%rax
    incl 0x20000+id_off+width
    dec %ecx
    jne next_thread
    movl $1, 0x20000+id_off+width
    call *%rax
    call *%rax
    jmp done
    .endif
    .ifdef LONG_MODE
    call *%rax
    .else
    call *%eax
    .endif
    movl $0x23100, 0x23000
    movl $0x23100, head+width
    mov $0x31000, %eax
    .ifdef LONG_MODE
    call *%rax
    .else
    call *%eax
    .endif
    movl $501, 0x20000+id_off+width
    movl $0x23200, 0x23000
    movl $0x23200, head+width
    .ifdef LONG_MODE
    mov $4100, %ecx
    movabs $0x7f8000041100, %rax
    call *%rax
    movabs $0x7f8000041000, %rax
    call *%rax
    .else
    mov $0x41000, %eax
    call *%eax
    .endif
done:
    xor %eax,%eax
    out %al, $0xf4
    hlt
.ifdef CRYPTO_ROUND
round_start:
    .rept crypto_copies
    add %ebx,%eax
    xor %eax,%edx
    rol $16,%edx
    add %edx,%ecx
    xor %ecx,%ebx
    rol $12,%ebx
    add %ebx,%eax
    xor %eax,%edx
    rol $8,%edx
    add %edx,%ecx
    xor %ecx,%ebx
    rol $7,%ebx
    .endr
    .set last_rotation, .-3
    ret
round_end:
other_rotation:
    ror $25,%ebx
    ret
.endif
.ifdef COMPILER_FIXTURE
compiler_text:
    .incbin "compiler.text"
compiler_end:
.endif
.code16
.org 0xfff0
    ljmp $0xf000,$0
.org 0x10000
