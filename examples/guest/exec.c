// execve: cold re-execs itself with the new image, so the execed process is also
// running under cold rather than becoming a native one.
//
// argv[1] is the image to exec; everything after it becomes that image's argv.
#include "guest.h"

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    char **envp = (char **)&stack[1 + argc + 1];
    if (argc < 2) {
        fail("exec: want an image path\n", 1);
    }
    puts_raw("exec\n");
    // argv[0] is deliberately not the image path: a shell execs `/bin/ls` as
    // `ls`, and the exec'd image has to see the name it was given.
    char *child_argv[4] = {"custom-argv0", argv[1], "extra", 0};
    // Returns only on failure: on success the process image is replaced.
    i64 r = sys3(SYS_EXECVE, (i64)argv[1], (i64)child_argv, (i64)envp);
    fail("execve failed\n", 2);
    return (int)r;
}
