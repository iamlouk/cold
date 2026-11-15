// A shared library with an initialiser. ld.so runs a dependency's initialisers
// before the executable's, so this 'L' must come before the main image's 'M'.
#include "guest.h"

__attribute__((constructor)) static void libinit(void) {
    char c = 'L';
    write_fd(1, &c, 1);
}
