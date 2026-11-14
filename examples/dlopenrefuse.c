/* Everything `dlopen` refuses, and the one thing it answers with a zero.
 *
 * Each of these is a documented behaviour with a specific message, so each is
 * worth pinning: a refactor that changed a message or turned a refusal into a
 * crash would otherwise ship silently.
 *
 * The `RTLD_GLOBAL` and `RTLD_NOLOAD` cases have to come *before* the plain
 * `dlopen`, or the idempotence path returns the cached handle and the mode check
 * is never reached. */
#include <dlfcn.h>
#include <stdio.h>

/* glibc declares these only under _GNU_SOURCE, and the sysroot's headers are
 * trimmed; the signatures are the ABI's. */
extern void *dlvsym(void *handle, const char *symbol, const char *version);
extern int dlinfo(void *handle, int request, void *arg);
extern void *dlmopen(long nsid, const char *file, int mode);
typedef struct {
    const char *dli_fname;
    void *dli_fbase;
    const char *dli_sname;
    void *dli_saddr;
} Dl_info;
extern int dladdr(const void *addr, Dl_info *info);

int main(void) {
    void *g = dlopen("libdlopenplug.so", RTLD_NOW | RTLD_GLOBAL);
    printf("RTLD_GLOBAL = %s, dlerror = %s\n", g ? "ok" : "refused", dlerror());

    void *n = dlopen("libdlopenplug.so", RTLD_NOW | RTLD_NOLOAD);
    printf("RTLD_NOLOAD = %s, dlerror = %s\n", n ? "ok" : "refused", dlerror());

    void *h = dlopen("libdlopenplug.so", RTLD_NOW);
    if (!h) {
        printf("dlopen failed: %s\n", dlerror());
        return 1;
    }

    printf("dlvsym = %p, dlerror = %s\n", dlvsym(h, "plug_answer", "V1"), dlerror());
    printf("dlinfo = %d, dlerror = %s\n", dlinfo(h, 2, 0), dlerror());
    printf("dlmopen = %p, dlerror = %s\n", dlmopen(0, "libdlopenplug.so", RTLD_NOW), dlerror());

    /* `dladdr` returning 0 is a real answer ("no object contains this
     * address"), not a failure, so it must not set an error. */
    Dl_info info;
    printf("dladdr = %d, dlerror = %s\n", dladdr((void *)h, &info), dlerror());

    /* A handle cold never handed out. */
    printf("dlclose(bogus) = %d, dlerror = %s\n", dlclose((void *)0x1234), dlerror());

    /* A library with a PT_TLS segment: its block would have to be placed
     * relative to a thread pointer that is already fixed. */
    void *t = dlopen("libdlopenplugtls.so", RTLD_NOW);
    printf("tls = %s, dlerror = %s\n", t ? "ok" : "refused", dlerror());
    return 0;
}
