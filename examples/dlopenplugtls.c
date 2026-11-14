/* A `dlopen`ed library with a `PT_TLS` segment. cold refuses it: the block would
 * have to be placed relative to a thread pointer that is already fixed, and a
 * general-dynamic library reaches it through a DTV cold does not build. */
__thread int plug_tls = 5;

int plug_tls_answer(void) { return plug_tls; }
