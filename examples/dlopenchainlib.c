/* The dependency of `dlopenchain.c`: a library that is only ever reached through
 * another library's `DT_NEEDED`, and only after the guest has started. */
int chain_value(void) { return 40; }
