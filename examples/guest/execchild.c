// The image `exec.c` execs. It prints its own argv and exits with a fixed code,
// so the test can tell both that the exec'd image ran and that its status
// reached the caller.
#include "guest.h"

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    puts_raw("execchild\n");
    for (u64 i = 0; i < argc; i++) {
        puts_raw("argv: ");
        puts_raw(argv[i]);
        puts_raw("\n");
    }
    exit_group(42);
    return 0;
}
