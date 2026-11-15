// A real musl pthread guest: the same ground as examples/pthreads.c, through a
// libc that shares none of its code.
//
// musl's `pthread_create` is not glibc's. It maps the thread's stack and its TCB
// in one `mmap`, puts the TCB at the *top* of that mapping, and reaches every
// `__thread` variable as `TP - offset` with no DTV and no `__tls_get_addr`.
// glibc builds a `struct pthread` with the TCB at the bottom and a DTV for the
// dynamic model. Both end at `clone` with `CLONE_SETTLS`, but nothing between
// `pthread_create` and that syscall is shared, so a loader that satisfies one
// can still fail the other.
//
// `pthread_self()` is the sharper check of the two. musl's is literally the
// thread pointer, so two threads reporting different `self` values *is* two
// threads with different TPs — glibc's returns a pointer into the TCB, which a
// loader could get right while still handing every thread the same TP.
//
// Built in an alpine container (musl, static-pie, no sysroot):
//   docker run --rm --platform linux/arm64 -v "$PWD/examples:/e" alpine:3.20 \
//     sh -c 'apk add gcc musl-dev && gcc -static-pie -O1 -o /e/pthreads_musl.elf /e/pthreads_musl.c'
//
// Two loader bugs stood between this fixture and a passing run, and both are
// worth knowing about because they are not musl-specific:
//
//   1. musl passes `CLONE_DETACHED` (0x400000) in its `clone` flags. Linux has
//      ignored that flag since 2.6.16; cold's `CLONE_SUPPORTED` did not include
//      it, so `clone` answered `EINVAL` and `pthread_create` reported `EAGAIN`.
//   2. musl maps the thread stack `PROT_NONE` and then `mprotect`s the part
//      above the guard page. The guard is one 4 KiB page and this host's page
//      size is 16 KiB, so the range was not host-page-aligned and the host
//      `mprotect` answered `EINVAL`. `Mem::protect_guest` now rounds out to
//      host pages, which is the only thing a 4 KiB guest on a 16 KiB host can
//      do.
//
// A third bug was not musl-specific but only musl exposed it: cold used to drop
// the guest's `msr tpidr_el0` on the floor. glibc's ld.so installs a pointer
// cold had already filled in, so dropping it was invisible; musl's `__init_tp`
// builds its `struct pthread` in the image's own `PT_TLS` block, so dropping it
// left `pthread_self()` pointing at cold's block while libc had filled in the
// image's. `patch_thread_pointer` now traps the write and records it.
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

// musl's headers do not ship `asm/unistd.h`, so `syscall()` is not available;
// this is the same `svc` the freestanding fixtures use.
static long gettid_raw(void) {
    register long x8 __asm__("x8") = 178;
    register long x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}

// Local-exec: this is `TP - 8`, read with no call and no DTV.
static __thread long tls_counter;

static void *worker(void *arg) {
    long n = (long)arg;
    tls_counter = n * 100;
    printf("worker %ld tid=%ld self=%p tls=%ld\n", n, gettid_raw(),
           (void *)pthread_self(), tls_counter);
    return (void *)(n * 10);
}

// One worker at a time, so the output order is fixed. A second create after the
// first join is still worth doing: musl serialises `pthread_create` and
// `pthread_join` on `__thread_list_lock`, a futex, and a loader that leaves the
// lock held after the first join hangs here rather than in the first round.
static int run_one(long n) {
    pthread_t t;
    int rc = pthread_create(&t, NULL, worker, (void *)n);
    printf("pthread_create rc=%d\n", rc);
    if (rc != 0) {
        return rc;
    }
    void *ret = NULL;
    rc = pthread_join(t, &ret);
    printf("pthread_join rc=%d ret=%ld\n", rc, (long)ret);
    return rc;
}

int main(void) {
    tls_counter = 1;
    printf("main tid=%ld self=%p tls=%ld\n", gettid_raw(),
           (void *)pthread_self(), tls_counter);

    if (run_one(7) != 0) {
        return 1;
    }
    // The main thread's copy must be untouched by the worker's store.
    printf("main tls after=%ld\n", tls_counter);

    if (run_one(9) != 0) {
        return 1;
    }
    printf("main tls final=%ld\n", tls_counter);
    return 0;
}
