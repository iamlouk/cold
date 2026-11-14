/* The library `dlopenmain.c` loads at runtime. It is built as a plain shared
 * object with no dependencies, so the only thing `dlopen` has to do is place it,
 * relocate it, and hand back a handle. */
int plug_answer(void) { return 42; }
