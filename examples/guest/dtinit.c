// A guest whose only initialiser is DT_INIT (the single-function form) rather
// than DT_INIT_ARRAY. The loader must call it before `guest_main`: the output is
// "IS", not "SI". lld only emits DT_INIT when a `_init` symbol is defined, which
// is why the function is named that and pinned to `.init`.
#include "guest.h"

static void emit(char c) { write_fd(1, &c, 1); }

__attribute__((section(".init"), used)) void _init(void) { emit('I'); }

int guest_main(u64 *stack) {
    (void)stack;
    emit('S');
    exit_group(0);
    return 0;
}
