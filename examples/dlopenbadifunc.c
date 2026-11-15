/* A `dlopen`ed library whose ifunc resolver returns 0.
 *
 * That is the only way to fail a `dlopen` *after* the image is already in the
 * list: `load_group` succeeds, and `run_pending` then refuses the resolver's
 * answer. The image is loaded and relocated but its initialisers never ran, so
 * a second `dlopen` of it must report the failure rather than hand back a
 * handle.
 *
 * `-Wl,-Bsymbolic` is what makes lld emit an `R_AARCH64_IRELATIVE` for the
 * reference to `foo`. Without it the symbol stays preemptible and the
 * relocation is an `ABS64` against the ifunc, which cold resolves to the
 * resolver's address without ever calling it. */
static void *resolver(void) {
    return 0;
}

static void foo(void) __attribute__((ifunc("resolver")));

/* The reference that forces the relocation. Exported so it is not dropped. */
void (*foo_ptr)(void) = foo;
