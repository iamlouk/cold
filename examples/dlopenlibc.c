/* `dlopen` of a library that is already loaded.
 *
 * libc is in the namespace from the start, so this is `dlopen`'s idempotent
 * path: the loader matches the name against the images the guest started with
 * and hands back the `struct link_map` it built for that image at startup. The
 * map *is* the handle, so an image whose map was never assigned reads as "a
 * previous load of this library failed" — an error for a library that is
 * plainly there.
 *
 * The symbol is `atoi` because it is in libc, is not a macro, is a plain
 * `FUNC` rather than an `IFUNC` (cold's `dlsym` returns an ifunc's resolver,
 * not the implementation it picks), and its result is printable. */
#include <dlfcn.h>
#include <stdio.h>

int main(void) {
    void *h = dlopen("libc.so.6", RTLD_LAZY);
    if (!h) {
        printf("dlopen(libc.so.6) failed: %s\n", dlerror());
        return 1;
    }
    printf("dlopen(libc.so.6) ok\n");

    int (*atoi_fn)(const char *) = (int (*)(const char *))dlsym(h, "atoi");
    if (!atoi_fn) {
        printf("dlsym(atoi) failed: %s\n", dlerror());
        return 2;
    }
    printf("atoi(\"42\") = %d\n", atoi_fn("42"));

    /* A second `dlopen` is the same handle, not a second copy of libc. */
    void *again = dlopen("libc.so.6", RTLD_LAZY);
    printf("same handle = %s\n", again == h ? "yes" : "no");

    /* ld.so is a startup image too, and not the main one: its map is the second
     * one `_dl_ns[0]` chains. `_rtld_global` is the symbol cold fills in, so
     * finding it proves the handle is ld.so's own map and not the main one. */
    void *ld = dlopen("ld-linux-aarch64.so.1", RTLD_LAZY);
    printf("dlopen(ld.so) = %s\n", ld ? "ok" : dlerror());
    printf("dlsym(ld.so, _rtld_global) = %s\n",
           ld && dlsym(ld, "_rtld_global") ? "found" : "missing");
    return 0;
}
