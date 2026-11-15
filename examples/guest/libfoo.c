// A freestanding shared library: the loader's mini ld.so has to map it, resolve
// `foo` for the main image, and apply the JUMP_SLOT relocation.
int foo(void) { return 42; }
