// Offset probe: prints stdin's address and libc's link_map address so
// LM_FROM_STDIN (= link_map - stdin) can be recomputed after any rebuild
// (new binary, new glibc, or a different jail/runtime). Must be compiled
// with the exact same libc/ld as the real target (same flags as
// ret2namespace.c, plus -ldl) and run inside the actual deployed jail —
// link_map's position depends on the loader's heap allocation state, which
// drifts between environments the same way LD_DRIFT does (see README,
// "Deriving the Offsets").
//
// LM_LNS = LM_FROM_STDIN + 0x30 (offsetof(link_map, l_ns) for this glibc
// ABI); sanity-check it by reading the raw int32 there and confirming it is
// 0 (the default namespace) before any injection has happened.
#define _GNU_SOURCE
#include <stdio.h>
#include <dlfcn.h>
#include <link.h>

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("stdin: %p\n", (void *)stdin);

    void *h = dlopen("libc.so.6", RTLD_NOW | RTLD_NOLOAD);
    if (!h) { printf("dlopen failed\n"); return 1; }

    struct link_map *lm;
    if (dlinfo(h, RTLD_DI_LINKMAP, &lm) != 0) {
        printf("dlinfo failed\n");
        return 1;
    }
    printf("libc link_map: %p\n", (void *)lm);
    printf("l_ns @ +0x30: %d\n", *(int *)((char *)lm + 0x30));
    return 0;
}
