// Cross-object symbol resolution: `answer` is undefined here and defined in
// lib.c, so the linker has to resolve a CALL26 across two objects.
#include "guest.h"

extern int answer(void);

int guest_main(u64 *stack) {
    (void)stack;
    exit_group(answer());
    return 0;
}
