// An undefined weak symbol used as an absolute pointer must read 0, not the
// image's load bias.
//
// The ABI says an unresolved weak reference is NULL. The linker writes that 0
// into the image, so the loader must *not* also record an `R_AARCH64_RELATIVE`
// for it: a RELATIVE entry means "add the load bias", which would turn the NULL
// into the address the image happened to be mapped at.
//   clang --target=aarch64-linux-gnu -c weakabs_aarch64.s -o weakabs_aarch64.o
    .globl _start
    .weak missing
    .text
_start:
    adrp x0, ptr
    add  x0, x0, :lo12:ptr
    ldr  x0, [x0]
    cbnz x0, not_null
    mov  x0, #0             // NULL, as the ABI promises
    b    done
not_null:
    mov  x0, #1
done:
    mov  x8, #94            // SYS_exit_group
    svc #0

    .data
    .balign 8
ptr:
    .quad missing
