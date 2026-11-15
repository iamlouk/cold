// A shared library that defines three symbols cold implements itself, each
// returning a value that is obviously not the real one.
//
// The point is the *comparison*: if the loader resolves `pthread_self` to this
// definition, the guest sees 0xdead and reports "shadowed". If cold's own
// implementation wins, the guest sees the real value and reports "native". A
// test that only checked "the call returned something" would pass either way.
//
//   clang --target=aarch64-linux-gnu -fuse-ld=lld -shared -nostdlib \
//         -o libnative.so libnative_aarch64.s
    .globl pthread_self
    .globl getpid
    .globl gettid
    .text
pthread_self:
    mov x0, #0xdead
    ret
getpid:
    mov x0, #0xbeef
    ret
gettid:
    mov x0, #0xcafe
    ret
