/* `dlopen` a library whose `PT_TLS` segment uses the initial-exec model, and prove the
 * block cold placed in the reserved surplus is the one the library reads and writes:
 * the initial value 5 comes from the `PT_TLS` init image, and the write through
 * `plug_tls_set` is visible to the next call. */
#include <dlfcn.h>
#include <stdio.h>

int main(void) {
    void *h = dlopen("libdlopenplugietls.so", RTLD_NOW);
    if (!h) {
        printf("dlopen failed: %s\n", dlerror());
        return 1;
    }
    int (*answer)(void) = (int (*)(void))dlsym(h, "plug_tls_answer");
    int (*set)(int) = (int (*)(int))dlsym(h, "plug_tls_set");
    if (!answer || !set) {
        printf("dlsym failed: %s\n", dlerror());
        return 2;
    }
    printf("plug_tls_answer() = %d\n", answer());
    printf("plug_tls_set(42) = %d\n", set(42));
    printf("plug_tls_answer() = %d\n", answer());
    return 0;
}
