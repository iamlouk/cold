// The image `exec.c` execs. It prints its own argv and exits with a fixed code,
// so the test can tell both that the exec'd image ran and that its status
// reached the caller.
#include "guest.h"

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    puts_raw("execchild\n");
    for (u64 i = 0; i < argc; i++) {
        // One write per line: the test merges cold's verbose stderr into stdout,
        // and separate writes let that output land inside the line.
        char line[256];
        const char prefix[] = "argv: ";
        u64 plen = sizeof(prefix) - 1;
        u64 j = 0;
        for (; j < plen; j++) line[j] = prefix[j];
        for (u64 k = 0; argv[i][k] && j < sizeof(line) - 2; k++) line[j++] = argv[i][k];
        line[j++] = '\n';
        write_fd(1, line, j);
    }
    exit_group(42);
    return 0;
}
