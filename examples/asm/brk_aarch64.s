// A guest that executes its own `brk #0`: the loader must report it as a
// guest trap (exit 126), not treat it as an intercepted syscall.
.globl _start
_start:
    brk #0
