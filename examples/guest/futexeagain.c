// FUTEX_WAIT on a word whose value is not the expected one must return EAGAIN
// without sleeping.
//
// The wait carries a timeout even though it should never reach it: a broken
// value check would otherwise block forever with nothing to wake it, and the
// suite would hang instead of reporting. ETIMEDOUT here means the check is gone.
#include "guest.h"

static u32 word = 7;

int guest_main(u64 *sp) {
    (void)sp;
    struct timespec ts = futex_deadline(WAIT_SECONDS);
    i64 r = futex_wait_timeout(&word, 0, &ts);
    if (!failed(r) || err(r) != EAGAIN) {
        fail("expected EAGAIN\n", 1);
    }
    // The matching value is deliberately not tried here. It would sleep, and a
    // test of "it sleeps" has no bound of its own: if the timeout is broken the
    // guest blocks forever and the suite hangs. `futextimeout` covers that case
    // with a waker as a backstop.
    exit_group(0);
    return 0;
}
