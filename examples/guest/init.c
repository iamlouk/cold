// A guest with initialisers: `.init_array` holds two functions that the loader
// must call before `guest_main`, in array order. Each writes one byte, so the
// output order proves the ordering: "AB" from the initialisers, then "S".
#include "guest.h"

static void emit(char c) { write_fd(1, &c, 1); }

__attribute__((constructor)) static void init_a(void) { emit('A'); }
__attribute__((constructor)) static void init_b(void) { emit('B'); }

int guest_main(u64 *stack) {
    (void)stack;
    emit('S');
    exit_group(0);
    return 0;
}
