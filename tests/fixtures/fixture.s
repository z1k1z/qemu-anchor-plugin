# A 64 KiB test ROM. Enter protected mode, create a synthetic 32-bit
# TEB, PEB and loader list in RAM, then add demo.dll after the first hit.
# A minimal PE-shaped buffer serves only to exercise the header reader.
.section .text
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
  .quad 0x00cf9a000000ffff
  .quad 0x00cf92000000ffff
  .quad 0x00cf92020000ffff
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
  mov $0x18, %eax
  mov %ax, %fs
  mov $0x1000, %eax
  mov %eax, %cr3
  # FS base = 0x20000. List initially points to its own head.
  movl $0x00021000, 0x20030
  movl $0x00022000, 0x2100c
  movl $0x0002200c, 0x2200c
  movl $0x0002200c, 0x23000
  movl $0x000f0000, 0x23018
  movl $0x00010000, 0x23020
  movl $0x00120010, 0x2302c
  movl $0x00024000, 0x23030
  movl $0x00650064, 0x24000
  movl $0x006f006d, 0x24004
  movl $0x0064002e, 0x24008
  movl $0x006c006c, 0x2400c
  # Prepare an 8 KiB buffer at 0x30000.
  mov $0x30000, %edi
  mov $0x800, %ecx
  xor %eax,%eax
  rep stosl
  movw $0x5a4d, 0x30000
  movl $0x80, 0x3003c
  movl $0x4550, 0x30080
  movw $0x14c, 0x30084
  movw $1, 0x30086
  movw $0xe0, 0x30094
  movw $0x10b, 0x30098
  movl $0x2000, 0x300d0
  movw $3, 0x300dc
  mov $0x30000, %edi
  mov $0x201, %eax
  mov $3, %ecx
test_marker:
  nop
  xchg %bx,%bx
  # Publish the entry to the loader list for hits 2 and 3.
  movl $0x00023000, 0x2200c
  dec %ecx
  jnz test_marker
  xor %eax,%eax
  # isa-debug-exit returns (value << 1) | 1, hence process exit code 1.
  out %al, $0xf4
  hlt
.code16
.org 0xfff0
  ljmp $0xf000,$0
.org 0x10000
