/* `dlopen` from a glibc guest: load a library that was not on the command line,
 * find a symbol in it, call it, and close it again.
 *
 * Every line printed here is a separate mechanism:
 *   - the handle proves the library was placed and relocated;
 *   - `plug ran` proves its `svc` sites were patched after the guest started;
 *   - `plug_name = plug` proves a `R_AARCH64_RELATIVE` in its `.data.rel.ro` got
 *     the load bias;
 *   - `plug init` proves its `DT_INIT_ARRAY` entry ran, and ran *during* the
 *     `dlopen` rather than later;
 *   - the `dlerror` lines prove the error string is per-call and cleared on read;
 *   - `after dlclose` proves the library stays mapped, and `same handle` proves
 *     a second `dlopen` is idempotent;
 *   - the second library proves the namespace list is walked, and that a
 *     `DT_NEEDED` of a `dlopen`ed library is followed;
 *   - `dlopen(dep)` proves that dependency got a map of its own, so `dlopen` of
 *     it is the idempotent path rather than "a previous load failed";
 *   - `RTLD_NEXT` proves the search starts after the caller, not at the global
 *     scope;
 *   - `badifunc again` proves a load that failed after the image was linked in
 *     stays failed. */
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
    printf("plug_name = %s\n", *(const char **)dlsym(h, "plug_name"));

    /* A miss sets the error; reading it clears it, so the second read is NULL. */
    void *missing = dlsym(h, "no_such_symbol");
    printf("missing = %p, dlerror = %s\n", missing, dlerror());
    printf("dlerror again = %s\n", dlerror());

    /* `dlopen(NULL)` is a handle on what is already loaded, and `RTLD_DEFAULT`
     * is the global scope: libc is in it, the RTLD_LOCAL plugin is not. */
    void *self = dlopen(NULL, RTLD_NOW);
    printf("dlopen(NULL) = %s\n", self ? "ok" : dlerror());
    printf("dlsym(RTLD_DEFAULT, printf) = %s\n",
           dlsym(RTLD_DEFAULT, "printf") ? "found" : "missing");
    printf("dlsym(RTLD_DEFAULT, plug_answer) = %s\n",
           dlsym(RTLD_DEFAULT, "plug_answer") ? "found" : "missing");

    /* `dlclose` succeeds but never unloads: cold has no unmap, so the handle
     * stays valid and the code stays mapped. */
    printf("dlclose = %d\n", dlclose(h));
    printf("after dlclose, dlsym = %s\n", dlsym(h, "plug_answer") ? "found" : "missing");
    printf("after dlclose, call = %d\n", answer());

    /* Idempotent: the same library again is the same handle, not a second copy. */
    void *again = dlopen("libdlopenplug.so", RTLD_NOW);
    printf("same handle = %s\n", again == h ? "yes" : "no");

    /* A second, different library, whose own DT_NEEDED has to be loaded too.
     * This is also what makes `link_into_namespace` walk a non-empty list. */
    void *chain = dlopen("libdlopenchain.so", RTLD_NOW);
    if (!chain) {
        printf("chain failed: %s\n", dlerror());
        return 3;
    }
    int (*chain_answer)(void) = (int (*)(void))dlsym(chain, "chain_answer");
    printf("chain_answer() = %d\n", chain_answer ? chain_answer() : -1);
    /* The dependency is in the plugin's scope, not the global one. */
    printf("dlsym(RTLD_DEFAULT, chain_value) = %s\n",
           dlsym(RTLD_DEFAULT, "chain_value") ? "found" : "missing");

    /* The dependency is loaded too, so `dlopen` of it by name is the idempotent
     * path — and it has to hand back a handle, not "a previous load of this
     * library failed". */
    void *dep = dlopen("libdlopenchainlib.so", RTLD_NOW);
    printf("dlopen(dep) = %s\n", dep ? "ok" : dlerror());
    int (*chain_value)(void) = dep ? (int (*)(void))dlsym(dep, "chain_value") : 0;
    printf("chain_value() = %d\n", chain_value ? chain_value() : -1);

    /* `RTLD_NEXT` searches everything loaded after the caller, so it finds the
     * RTLD_LOCAL plugin that `RTLD_DEFAULT` above could not. */
    printf("dlsym(RTLD_NEXT, plug_answer) = %s\n",
           dlsym(RTLD_NEXT, "plug_answer") ? "found" : "missing");

    /* `dlsym` of an ifunc has to call the resolver: the symbol's value is the
     * resolver's address, not the implementation's. */
    void *ifh = dlopen("libdlopenifunc.so", RTLD_NOW);
    int (*plug_ifunc)(void) = ifh ? (int (*)(void))dlsym(ifh, "plug_ifunc") : 0;
    printf("plug_ifunc() = %d\n", plug_ifunc ? plug_ifunc() : -1);

    /* A library whose ifunc resolver returns 0 fails after it is already in the
     * image list. A second `dlopen` must report the failure, not hand back a
     * handle to a library whose initialisers never ran. */
    void *badifunc = dlopen("libdlopenbadifunc.so", RTLD_NOW);
    printf("badifunc = %s\n", badifunc ? "ok" : "nil");
    void *badifunc_again = dlopen("libdlopenbadifunc.so", RTLD_NOW);
    printf("badifunc again = %s\n", badifunc_again ? "ok" : "nil");

    void *bad = dlopen("libnosuchplugin.so", RTLD_NOW);
    printf("bad = %p, dlerror = %s\n", bad, dlerror());
    return 0;
}
