// A shared library whose exported symbol is an ifunc, so a caller in another
// image can only get its address by calling the resolver.
static int impl_a(void) { return 7; }

static void *resolver(void) { return impl_a; }

int pick(void) __attribute__((ifunc("resolver")));
