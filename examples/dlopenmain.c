/* `dlopen` from a glibc guest: load a library that was not on the command line,
 * find a symbol in it, call it, and close it again.
 *
 * Every line printed here is a separate mechanism: the handle proves the library
 * was placed and relocated, the call proves `dlsym` returned a real address, the
 * `dlerror` lines prove the error string is per-call and cleared on read, and the
 * last `dlopen` proves a missing library is reported rather than fatal. */
#include <dlfcn.h>
#include <stdio.h>

int main(void) {
    void *h = dlopen("libdlopenplug.so", RTLD_NOW);
    if (!h) {
        printf("dlopen failed: %s\n", dlerror());
        return 1;
    }
    printf("dlopen ok\n");

    int (*answer)(void) = (int (*)(void))dlsym(h, "plug_answer");
    if (!answer) {
        printf("dlsym failed: %s\n", dlerror());
        return 2;
    }
    printf("plug_answer() = %d\n", answer());

    /* A miss sets the error; reading it clears it, so the second read is NULL. */
    void *missing = dlsym(h, "no_such_symbol");
    printf("missing = %p, dlerror = %s\n", missing, dlerror());
    printf("dlerror again = %s\n", dlerror());

    /* `dlopen(NULL)` is a handle on what is already loaded, so `RTLD_DEFAULT`
     * finds libc's symbols through it. The plugin is RTLD_LOCAL, so it is not
     * in that scope: only its own handle sees it. */
    void *self = dlopen(NULL, RTLD_NOW);
    printf("dlopen(NULL) = %s\n", self ? "ok" : dlerror());
    printf("dlsym(RTLD_DEFAULT, printf) = %s\n",
           dlsym(RTLD_DEFAULT, "printf") ? "found" : "missing");
    printf("dlsym(RTLD_DEFAULT, plug_answer) = %s\n",
           dlsym(RTLD_DEFAULT, "plug_answer") ? "found" : "missing");

    printf("dlclose = %d\n", dlclose(h));

    void *bad = dlopen("libnosuchplugin.so", RTLD_NOW);
    printf("bad = %p, dlerror = %s\n", bad, dlerror());
    return 0;
}
