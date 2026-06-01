// hash.c — djb2 password hashing for xv6 kernel
// Compiled into kernel — no stdlib available, no malloc, no printf
#include "types.h"
#include "hash.h"


// djb2 hash by Dan Bernstein
// hash * 33 + c, starting seed 5381
// Why djb2: zero dependencies, good avalanche effect for short strings
uint
hash_password(const char *password)
{
    uint hash = 5381;
    int c;
    while ((c = *password++) != 0) {
        hash = ((hash << 5) + hash) + (uint)c;        // hash * 33 + c
    }
    return hash;
}
