// dlopen/dlsym cost, from a glibc guest: time the first dlopen, then a loop of
// dlsym on the handle's scope and on RTLD_DEFAULT, then a batch of dlopen calls
// of distinct plugin copies (the load path: map, relocate, patch, init).
//
//   BENCH <tag> dlopen_first_ns <ns>     one dlopen of libbenchplug.so
//   BENCH <tag> dlsym_first_ns <ns>      the first dlsym on a handle (builds the scope)
//   BENCH <tag> dlsym_handle_ns <ns>     per-dlsym on the handle, loop of N
//   BENCH <tag> dlsym_default_ns <ns>    per-dlsym on RTLD_DEFAULT, loop of N
//   BENCH <tag> dlopen_fresh_ns <ns>     one per distinct plugin copy
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define N_DLSYM 20000
#define N_DLOPEN 8

static long diff_ns(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000000000L + (b.tv_nsec - a.tv_nsec);
}

int main(int argc, char **argv) {
    const char *tag = argc >= 2 ? argv[1] : "dl";
    struct timespec t0, t1;
    volatile uintptr_t sink = 0;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    void *h = dlopen("libbenchplug.so", RTLD_NOW);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (!h) {
        printf("dlopen failed: %s\n", dlerror());
        return 1;
    }
    printf("BENCH %s dlopen_first_ns %ld\n", tag, diff_ns(t0, t1));

    clock_gettime(CLOCK_MONOTONIC, &t0);
    sink += (uintptr_t)dlsym(h, "plug_answer");
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("BENCH %s dlsym_first_ns %ld\n", tag, diff_ns(t0, t1));

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < N_DLSYM; i++) {
        sink += (uintptr_t)dlsym(h, "plug_answer");
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("BENCH %s dlsym_handle_ns %ld\n", tag, diff_ns(t0, t1) / N_DLSYM);

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < N_DLSYM; i++) {
        sink += (uintptr_t)dlsym(RTLD_DEFAULT, "printf");
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("BENCH %s dlsym_default_ns %ld\n", tag, diff_ns(t0, t1) / N_DLSYM);

    for (int m = 0; m < N_DLOPEN; m++) {
        char name[64];
        snprintf(name, sizeof name, "libbenchplug%d.so", m);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        void *h2 = dlopen(name, RTLD_NOW);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (!h2) {
            printf("dlopen %s failed: %s\n", name, dlerror());
            return 2;
        }
        printf("BENCH %s dlopen_fresh_ns %ld\n", tag, diff_ns(t0, t1));
    }
    printf("sink %lu\n", (unsigned long)sink);
    return 0;
}
