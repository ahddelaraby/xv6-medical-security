// mkpasswd.c — runs on KALI HOST to generate hashed passwords
// Copy the output numbers into mkfs.c
#include <stdio.h>
#include <string.h>

// MUST be byte-for-byte identical to hash.c in the kernel
unsigned int hash_password(const char *password) {
    unsigned int hash = 5381;
    int c;
    while ((c = *password++) != 0)
        hash = ((hash << 5) + hash) + (unsigned int)c;
    return hash;
}

int main() {
    // Format: username:uid:gid:hashed_password
    printf("admin:0:0:%u\n",   hash_password("admin123"));
    printf("patient:1:1:%u\n", hash_password("patient123"));
    printf("doctor:2:2:%u\n",  hash_password("doctor123"));
    return 0;
}
