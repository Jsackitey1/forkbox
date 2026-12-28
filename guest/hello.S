# Forkbox Stage 3 test guest: 16-bit real mode, no BIOS, no stack use.
# Writes "hello\n" to the COM1 serial port (0x3f8) one byte at a time,
# then halts. The VMM turns each port write into a KVM_EXIT_IO and
# prints the byte; HLT becomes KVM_EXIT_HLT and ends the run.
#
# Rebuild the checked-in flat binary with:
#   as --32 -o hello.o hello.S
#   ld -m elf_i386 -Ttext 0 --oformat binary -o hello.bin hello.o
	.code16
	.text
	.globl _start
_start:
	mov $0x3f8, %dx
	mov $'h', %al
	out %al, %dx
	mov $'e', %al
	out %al, %dx
	mov $'l', %al
	out %al, %dx
	mov $'l', %al
	out %al, %dx
	mov $'o', %al
	out %al, %dx
	mov $'\n', %al
	out %al, %dx
	hlt
