/* A `dlopen`ed library with a `PT_TLS` segment, built for the initial-exec model
 * (`-ftls-model=initial-exec`): its TLS accesses are `TPREL64` relocations, which cold
 * resolves itself against the block it placed in the reserved surplus — so `dlopen`
 * succeeds. A general-dynamic build of the same source is refused (see dlopenrefuse). */
__thread int plug_tls = 5;

int plug_tls_answer(void) { return plug_tls; }

int plug_tls_set(int v) {
    plug_tls = v;
    return plug_tls;
}
