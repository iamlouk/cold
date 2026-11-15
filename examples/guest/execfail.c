// `execve` reports a bad image to the guest rather than ending the process.
//
// That is what lets `sh` print "not found" and carry on: cold re-execs itself,
// so without the check the whole process would die with a loader error instead
// of returning an errno the caller can handle.
//
// argv[1] is a path that does not exist, argv[2] one that is not executable,
// argv[3] one that is executable but not an ELF.
#include "guest.h"

static i64 try_exec(char *path, char **envp) {
    char *argv[2] = {"x", 0};
    return sys3(SYS_EXECVE, (i64)path, (i64)argv, (i64)envp);
}

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    char **envp = (char **)&stack[1 + argc + 1];
    if (argc < 4) {
        fail("execfail: want a missing, a non-exec and a non-ELF path\n", 1);
    }
    if (try_exec(argv[1], envp) != -ENOENT) {
        fail("missing\n", 2);
    }
    if (try_exec(argv[2], envp) != -EACCES) {
        fail("noexec\n", 3);
    }
    if (try_exec(argv[3], envp) != -ENOEXEC) {
        fail("notelf\n", 4);
    }
    puts_raw("execfail\n");
    exit_group(0);
    return 0;
}
