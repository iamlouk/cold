// The executable half of the initialiser-ordering test: its own initialiser
// writes 'M' and must run after the library's 'L', then `guest_main` writes 'S'.
#include "guest.h"

static void emit(char c) { write_fd(1, &c, 1); }

__attribute__((constructor)) static void maininit(void) { emit('M'); }

int guest_main(u64 *stack) {
    (void)stack;
    emit('S');
    exit_group(0);
    return 0;
}
