// Reads argc/argv from the initial stack: prints argv[1] if present, then exits
// with argc. The entry shim is what makes this expressible in C at all.
#include "guest.h"

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    if (argc >= 2) {
        // The whole line in one write: two writes can interleave with another
        // writer's output between them, and a line split that way no longer
        // matches an anchored FileCheck pattern.
        char line[256];
        u64 n = 0;
        while (argv[1][n] != '\0' && n + 1 < sizeof(line)) {
            line[n] = argv[1][n];
            n++;
        }
        line[n] = '\n';
        write_fd(1, line, n + 1);
    }
    exit_group((int)argc);
    return 0;
}
