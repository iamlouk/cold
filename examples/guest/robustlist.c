// `getgroups` and the robust-list pair.
//
// getgroups: cold has no group database, so the supplementary list is empty —
// the same answer Linux gives a process with zero supplementary groups. The
// size-0 form is the count query and returns 0 without touching the pointer, a
// negative size is EINVAL, and a sized call writes nothing (there are no
// groups), so even a bad pointer is not EFAULT — the kernel does not touch it
// either when it has no groups to copy.
//
// set/get_robust_list: the head is recorded and get round-trips it, with the
// kernel's `struct robust_list_head` size (24) as the length — any other length
// is EINVAL. A pid that is not the calling thread is ESRCH. The list is never
// walked at thread exit; the warning says so once.
#include "guest.h"

// The kernel's `struct robust_list_head`: three words, 24 bytes.
struct robust_list_head {
    u64 list;
    u64 futex_offset;
    u64 list_op_pending;
};

static struct robust_list_head head;

int guest_main(u64 *sp) {
    (void)sp;

    // The count query: zero supplementary groups.
    if (sys2(SYS_GETGROUPS, 0, 0) != 0) {
        fail("getgroups(0) != 0\n", 1);
    }
    // A negative size is EINVAL, as Linux has it.
    i64 r = sys2(SYS_GETGROUPS, -1, 0);
    if (!failed(r) || err(r) != EINVAL) {
        fail("getgroups(-1) not EINVAL\n", 2);
    }
    // A sized call still returns 0 and writes nothing.
    u64 buf[4] = {0xaaaa, 0xbbbb, 0xcccc, 0xdddd};
    r = sys2(SYS_GETGROUPS, 4, buf);
    if (r != 0) {
        fail("getgroups(4) != 0\n", 3);
    }
    if (buf[0] != 0xaaaa) {
        fail("getgroups wrote to the list\n", 4);
    }

    // set_robust_list insists on the head's real size.
    r = sys2(SYS_SET_ROBUST_LIST, &head, 8);
    if (!failed(r) || err(r) != EINVAL) {
        fail("set_robust_list len!=24 not EINVAL\n", 5);
    }
    r = sys2(SYS_SET_ROBUST_LIST, &head, sizeof head);
    if (r != 0) {
        fail("set_robust_list\n", 6);
    }
    // get_robust_list(0, ...) round-trips the head and the length.
    u64 got_head = 0, got_len = 0;
    r = sys3(SYS_GET_ROBUST_LIST, 0, &got_head, &got_len);
    if (r != 0) {
        fail("get_robust_list\n", 7);
    }
    if (got_head != (u64)&head) {
        fail("robust head did not round-trip\n", 8);
    }
    if (got_len != sizeof head) {
        fail("robust len != 24\n", 9);
    }
    // A pid that is not this thread is ESRCH.
    r = sys3(SYS_GET_ROBUST_LIST, 0x7fffffff, &got_head, &got_len);
    if (!failed(r) || err(r) != ESRCH) {
        fail("get_robust_list(other pid) not ESRCH\n", 10);
    }

    puts_raw("robustlist\n");
    exit_group(0);
    return 0;
}
