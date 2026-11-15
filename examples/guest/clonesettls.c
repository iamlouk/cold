// Per-thread thread pointers, without libc in the way.
//
// Every `mrs x<rt>, tpidr_el0` in the guest was rewritten into a trap that
// answers with the *calling thread's* pointer, so `CLONE_SETTLS` is the whole
// mechanism: the parent builds two blocks, hands one to each child, and each
// child reads its own back through the trap. The main thread's pointer must not
// move, which is what catches a runtime that keeps one pointer for the process.
#include "guest.h"

// A thread pointer has to point at something mapped, and the trap only hands the
// value back — it never dereferences it — so a static array is enough. The mark
// sits at the offset cold's own TCB occupies, which is where a real guest's first
// TLS variable would be.
#define BLOCK_WORDS 64
#define MARK_OFF 0x10

static u64 block_a[BLOCK_WORDS];
static u64 block_b[BLOCK_WORDS];

static volatile u32 seen_a;
static volatile u32 seen_b;
static volatile u32 done_a;
static volatile u32 done_b;

// The rewritten `mrs`. `volatile` keeps the compiler from folding the two reads
// in `guest_main` into one.
static u64 read_tp(void) {
    u64 tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    return tp;
}

static void child(void *arg) {
    u64 want = (u64)arg;
    u64 tp = read_tp();
    if (tp != want) {
        fail("wrong tp\n", 1);
    }
    // The block the parent filled, reached through the pointer the trap returned.
    if (*(volatile u64 *)(tp + MARK_OFF) != want + 0x100) {
        fail("wrong block\n", 2);
    }
    // A store through the pointer must land in this thread's block only.
    *(volatile u64 *)(tp + MARK_OFF) = want + 0x200;
    if (want == (u64)block_a) {
        seen_a = 1;
        while (done_a == 0) {
        }
    } else {
        seen_b = 1;
        while (done_b == 0) {
        }
    }
    thread_exit(0);
}

int guest_main(u64 *stack) {
    (void)stack;

    u64 main_tp = read_tp();
    if (main_tp == 0) {
        fail("no main tp\n", 3);
    }
    block_a[MARK_OFF / 8] = (u64)block_a + 0x100;
    block_b[MARK_OFF / 8] = (u64)block_b + 0x100;

    void *stack_a = mmap_anon(65536);
    void *stack_b = mmap_anon(65536);
    if (failed((i64)stack_a) || failed((i64)stack_b)) {
        fail("mmap\n", 4);
    }

    i64 tid_a = clone_thread_tls((char *)stack_a + 65536, NULL, NULL, child,
                                 (void *)block_a, CLONE_THREAD_FLAGS, block_a);
    if (failed(tid_a)) {
        fail("clone a\n", 5);
    }
    i64 tid_b = clone_thread_tls((char *)stack_b + 65536, NULL, NULL, child,
                                 (void *)block_b, CLONE_THREAD_FLAGS, block_b);
    if (failed(tid_b)) {
        fail("clone b\n", 6);
    }

    // Both children must have run, and each must have seen its own pointer.
    if (wait_nonzero(&seen_a) != 0 || wait_nonzero(&seen_b) != 0) {
        fail("child never ran\n", 7);
    }
    // Each child's store went to its own block, and neither touched the other's
    // mark beyond the value it wrote.
    if (block_a[MARK_OFF / 8] != (u64)block_a + 0x200) {
        fail("block a\n", 8);
    }
    if (block_b[MARK_OFF / 8] != (u64)block_b + 0x200) {
        fail("block b\n", 9);
    }
    // The main thread's pointer is the process's, and no child moved it.
    if (read_tp() != main_tp) {
        fail("main tp moved\n", 10);
    }

    done_a = 1;
    done_b = 1;
    puts_raw("clonesettls\n");
    exit_group(0);
    return 0;
}
