/* A `dlopen`ed library whose exported symbol is an ifunc, so `dlsym` has to
 * call the resolver: the symbol's value is the resolver's address. */
static int impl(void) { return 11; }

static void *resolver(void) { return impl; }

int plug_ifunc(void) __attribute__((ifunc("resolver")));
