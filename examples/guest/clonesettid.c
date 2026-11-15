// `CLONE_CHILD_SETTID`: the child's tid is written by the *parent*, before
// `clone` returns.
//
// Linux writes both tid words in the parent — `CLONE_PARENT_SETTID` into the
// parent's word and `CLONE_CHILD_SETTID` into the child's — and both before the
// child runs. A loader that lets the child write its own word races the parent's
// first read of it, and loses whenever the parent gets there first.
//
// The deterministic half of the check is the bad pointer: Linux fails the whole
// `clone` with EFAULT, because the write happens before the thread exists. A
// child-side write cannot fail the call at all, so that case cannot pass by luck.
#include "guest.h"

static u32 child_word;
static u32 parent_word;
static volatile u32 started;
static u64 stack[GUEST_STACK_WORDS] __attribute__((aligned(16)));

static void child(void *arg) {
    (void)arg;
    // The child sees its own tid in the word the parent wrote.
    if (child_word != (u32)sys_gettid()) {
        fail("child word\n", 1);
    }
    publish(&started, 1);
    thread_exit(0);
}

int guest_main(u64 *sp) {
    (void)sp;

    // 1. A bad `child_tidptr` is EFAULT from `clone` itself, and no thread is
    //    created. The parent's word is left alone, because the kernel writes the
    //    child's word first and fails there — so a loader that wrote the parent's
    //    word first would have to undo it, and this is what notices.
    parent_word = 0xdeadbeef;
    i64 bad = clone_thread_flags(stack + GUEST_STACK_WORDS, &parent_word, (u32 *)1, child, NULL,
                                 CLONE_THREAD_FLAGS);
    if (!failed(bad) || err(bad) != EFAULT) {
        fail("bad child_tid should be EFAULT\n", 2);
    }
    if (parent_word != 0xdeadbeef) {
        fail("parent word written before the child's failed\n", 7);
    }

    // 2. The other way round: a good child word and a bad parent word. Linux
    //    ignores the failed store and returns the tid anyway; cold reports
    //    EFAULT, because a guest that asked for a word to be written and did not
    //    get it should be told. Either way the child's word must not be left
    //    naming a thread that never started.
    child_word = 0;
    bad = clone_thread_flags(stack + GUEST_STACK_WORDS, (u32 *)1, &child_word, child, NULL,
                             CLONE_THREAD_FLAGS);
    if (!failed(bad) || err(bad) != EFAULT) {
        fail("bad parent_tid should be EFAULT\n", 8);
    }
    if (child_word != 0) {
        fail("child word left naming a thread that never started\n", 9);
    }

    // 3. The real thing. Both words are read straight after the call, before the
    //    child has necessarily run at all: the parent wrote them, so they are
    //    already there.
    i64 tid = clone_thread_flags(stack + GUEST_STACK_WORDS, &parent_word, &child_word, child,
                                 NULL, CLONE_THREAD_FLAGS);
    if (failed(tid)) {
        fail("clone\n", 3);
    }
    if (child_word != (u32)tid) {
        fail("child word not written by the parent\n", 4);
    }
    if (parent_word != (u32)tid) {
        fail("parent word\n", 5);
    }
    if (wait_nonzero(&started) != 0) {
        fail("child never ran\n", 6);
    }

    puts_raw("clonesettid\n");
    exit_group(0);
    return 0;
}
