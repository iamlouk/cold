// A real glibc pthread guest: the acceptance test for per-thread TLS.
//
// Everything here goes through libc's own `pthread_create`, not through cold's
// `clone` shims, so it exercises the path a real program takes: glibc allocates
// a `struct pthread`, sets up the child's TLS block, and passes it as
// `CLONE_SETTLS`. Until cold honours that argument every thread shares the main
// thread's TCB, and `pthread_create` faults before it reaches a syscall.
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

// The sysroot's headers do not ship `asm/unistd.h`, so `syscall()` is not
// available; this is the same `svc` the guest fixtures use.
static long gettid_raw(void) {
    register long x8 __asm__("x8") = 178;
    register long x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}

// A thread-local variable is the point of the exercise: each thread must see
// its own copy, which only works if each thread has its own TP.
static __thread long tls_counter;

// cold intercepts `pthread_self` and answers with its own thread pointer, so a
// mismatch against the register means the stub is wrong.
static int self_is_tp(void) {
    unsigned long tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    return (unsigned long)pthread_self() == tp;
}

static void *worker(void *arg) {
    long n = (long)arg;
    tls_counter = n * 100;
    printf("worker %ld tid=%ld self=%p tls=%ld self_ok=%d\n", n, gettid_raw(),
           (void *)pthread_self(), tls_counter, self_is_tp());
    return (void *)(n * 10);
}

int main(void) {
    tls_counter = 1;
    printf("main tid=%ld self=%p tls=%ld self_ok=%d\n", gettid_raw(),
           (void *)pthread_self(), tls_counter, self_is_tp());

    pthread_t t;
    int rc = pthread_create(&t, NULL, worker, (void *)7L);
    printf("pthread_create rc=%d\n", rc);
    if (rc != 0) {
        return 1;
    }

    void *ret = NULL;
    rc = pthread_join(t, &ret);
    printf("pthread_join rc=%d ret=%ld\n", rc, (long)ret);

    // The main thread's copy must be untouched by the worker's store.
    printf("main tls after=%ld\n", tls_counter);
    return 0;
}
