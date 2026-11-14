// Second object for cross-object linking tests: _start (in main obj) calls
// answer() defined here (CALL26 across objects).
    .globl answer
    .text
answer:
    mov x0, #42
    ret
