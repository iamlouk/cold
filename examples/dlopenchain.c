/* A `dlopen`ed library with its own `DT_NEEDED`, which is the case that makes
 * `load_needed` run after the guest has started. `chain_answer` is 42 only if
 * `libdlopenchainlib.so` was found, placed and bound — the PLT slot has no
 * address until then. */
extern int chain_value(void);

int chain_answer(void) { return chain_value() + 2; }
