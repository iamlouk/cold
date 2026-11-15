// The syscalls that used to be stubs: `getcwd`, `readlinkat`, `prlimit64`,
// `getrandom` and `uname`. Each one now does the real thing, so each check here
// is against a value the host produced rather than a constant cold invented.
//
//   make -C tests build/sysinfo.elf
#include "guest.h"

#define SYS_PRLIMIT64 261
#define SYS_GETRANDOM 278
#define RLIMIT_NOFILE 7
#define AT_FDCWD (-100)

struct rlimit {
    u64 cur;
    u64 max;
};

struct utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

static int same(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)(stack + 1);

    // `getcwd` is the host's, not a hardcoded "/": the stub returned 2, which is
    // the length of "/" plus its NUL.
    char cwd[256];
    i64 n = sys2(SYS_GETCWD, cwd, sizeof cwd);
    if (n <= 2 || cwd[0] != '/') {
        fail("getcwd\n", 1);
    }

    // A length past any path is a cap on the answer, not a buffer size: Linux
    // answers the cwd, and cold must not allocate what the guest asked for.
    if (sys2(SYS_GETCWD, cwd, 0x7fffffffffffULL) <= 2) {
        fail("getcwd huge\n", 13);
    }

    // `readlinkat` resolves a real symlink, and a missing one is ENOENT.
    if (argc >= 2) {
        char target[256];
        i64 m = sys4(SYS_READLINKAT, AT_FDCWD, argv[1], target, sizeof target);
        if (m <= 0) {
            fail("readlinkat\n", 2);
        }
        target[m] = 0;
        if (!same(target, "/tmp")) {
            fail("readlinkat target\n", 3);
        }
        // The same cap: a huge length must not turn the answer into EINVAL.
        if (sys4(SYS_READLINKAT, AT_FDCWD, argv[1], target, 0x7fffffffffffULL) != m) {
            fail("readlinkat huge\n", 14);
        }
    }
    if (sys4(SYS_READLINKAT, AT_FDCWD, "/no/such/link", cwd, sizeof cwd) != -2) {
        fail("readlinkat enoent\n", 4);
    }

    // `prlimit64` reads the host's limit, and refuses to change it.
    struct rlimit rl = {0, 0};
    if (sys4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, 0, &rl) != 0 || rl.cur == 0) {
        fail("prlimit64 get\n", 5);
    }
    struct rlimit want = {64, 64};
    if (sys4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &want, 0) != -1) {
        fail("prlimit64 set\n", 6);
    }

    // `getrandom` is the host's entropy, so two calls differ.
    u8 a[16], b[16];
    if (sys2(SYS_GETRANDOM, a, sizeof a) != (i64)sizeof a) {
        fail("getrandom\n", 7);
    }
    if (sys2(SYS_GETRANDOM, b, sizeof b) != (i64)sizeof b) {
        fail("getrandom again\n", 8);
    }
    int differs = 0;
    for (unsigned i = 0; i < sizeof a; i++) {
        differs |= a[i] != b[i];
    }
    if (!differs) {
        fail("getrandom repeated\n", 9);
    }

    // `uname` fills every field, and the machine matches the guest's arch.
    struct utsname u;
    if (sys1(SYS_UNAME, &u) != 0) {
        fail("uname\n", 10);
    }
    if (!same(u.sysname, "Linux") || !same(u.machine, "aarch64")) {
        fail("uname fields\n", 11);
    }
    if (u.release[0] == 0 || u.version[0] == 0) {
        fail("uname empty\n", 12);
    }

    puts_raw("sysinfo\n");
    exit_group(0);
    return 0;
}
