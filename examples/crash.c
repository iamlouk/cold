// A guest that faults. The loader has to survive it and report the code a shell
// would, 128 + the signal number.
//
// This is the one path where the loader cannot return from the signal handler —
// returning re-executes the faulting instruction and faults again — so it jumps
// back to the frame that started the guest instead.
//
// `write` rather than `printf`: stdout is block-buffered when it is a pipe, so a
// buffered line would be lost in the fault and the test could not tell whether
// the guest ran at all.
#include <unistd.h>

int main(void) {
    write(1, "about to fault\n", 15);
    *(volatile int *)0 = 1;
    return 0;
}
