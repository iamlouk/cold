// A shared library that defines three symbols cold implements itself, each
// returning a value that is obviously not the real one.
//
// The point is the *comparison*: if the loader resolves `pthread_self` to this
// definition, the guest sees 0xdead and reports "shadowed". If cold's own
// implementation wins, the guest sees the real value and reports "native". A test
// that only checked "the call returned something" would pass either way.
//
// Deliberately does not include `guest.h`: it defines the real symbol names.
unsigned long pthread_self(void) { return 0xdead; }
int getpid(void) { return 0xbeef; }
int gettid(void) { return 0xcafe; }
