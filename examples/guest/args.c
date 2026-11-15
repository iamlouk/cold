// Reads argc/argv from the initial stack: prints argv[1] if present, then exits
// with argc. The entry shim is what makes this expressible in C at all.
#include "guest.h"

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    if (argc >= 2) {
        u64 n = 0;
        while (argv[1][n] != '\0') {
            n++;
        }
        write_fd(1, argv[1], n);
    }
    exit_group((int)argc);
    return 0;
}
