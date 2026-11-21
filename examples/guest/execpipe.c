// A descriptor has to survive `execve`, which is what makes `sh` able to run
// `ls | cat`: the shell pipes, forks, points the child's stdout at the write end
// and execs. cold re-execs itself, so the guest's numbering has to travel with
// it — this is the test for that.
//
// argv[1] is the image to exec.
#include "guest.h"

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    char **envp = (char **)&stack[1 + argc + 1];
    if (argc < 2) {
        fail("execpipe: want an image path\n", 1);
    }

    int fds[2];
    if (failed(sys2(SYS_PIPE2, (i64)fds, 0))) {
        fail("pipe2 failed\n", 2);
    }
    i64 pid = sys_fork();
    if (failed(pid)) {
        fail("fork failed\n", 3);
    }
    if (pid == 0) {
        // The write end moves to a descriptor that is not one of the standard
        // three, so the exec'd image can only reach it if cold carried the
        // guest's numbering across. Both original ends are closed so the
        // parent's read sees EOF once the writer is gone.
        if (failed(sys3(SYS_DUP3, fds[1], EXEC_PIPE_FD, 0))) {
            fail("dup3 failed\n", 4);
        }
        sys1(SYS_CLOSE, fds[0]);
        sys1(SYS_CLOSE, fds[1]);
        char *child_argv[2] = {argv[1], 0};
        sys3(SYS_EXECVE, (i64)argv[1], (i64)child_argv, (i64)envp);
        fail("execve failed\n", 5);
    }

    sys1(SYS_CLOSE, fds[1]);
    char buf[64];
    i64 n = sys3(SYS_READ, fds[0], (i64)buf, sizeof(buf));
    if (failed(n) || n == 0) {
        fail("read failed\n", 6);
    }
    sys1(SYS_CLOSE, fds[0]);
    // One write, not two: the test merges cold's verbose stderr into stdout, and a
    // second write lets that output land between the prefix and the payload.
    char line[80];
    const char prefix[] = "parent read: ";
    u64 plen = sizeof(prefix) - 1;
    for (u64 i = 0; i < plen; i++) line[i] = prefix[i];
    for (i64 i = 0; i < n; i++) line[plen + i] = buf[i];
    write_fd(1, line, plen + (u64)n);

    int status = 0;
    if (sys_wait4(pid, &status, 0, 0) != pid) {
        fail("wait4 failed\n", 7);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fail("child status wrong\n", 8);
    }
    exit_group(0);
    return 0;
}
