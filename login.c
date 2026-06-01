// login.c — medical device secure login gate
// Spawned by init instead of sh directly
// No user gets a shell without passing through this first
#include "types.h"
#include "stat.h"
#include "user.h"
#include "fcntl.h"

#define MAX_ATTEMPTS 3

int
main(void)
{
    char username[32], password[64];
    int attempts = 0;

    // Clear screen
    printf(1, "\033[2J\033[H");
    printf(1, "========================================\n");
    printf(1, "   MEDICAL DEVICE SECURE ACCESS SYSTEM  \n");
    printf(1, "   FDA / IEC-62443 Compliant            \n");
    printf(1, "========================================\n\n");

    while(attempts < MAX_ATTEMPTS) {
        printf(1, "Username: ");
        memset(username, 0, sizeof(username));
        gets(username, sizeof(username));
        int len = strlen(username);
        if(len > 0 && username[len-1] == '\n') username[len-1] = '\0';

        printf(1, "Password: ");
        memset(password, 0, sizeof(password));
        gets(password, sizeof(password));
        len = strlen(password);
        if(len > 0 && password[len-1] == '\n') password[len-1] = '\0';

        // Call kernel login syscall
        int uid = login(username, password);

        if(uid >= 0) {
            printf(1, "\n[OK] Welcome, %s (uid=%d)\n\n", username, uid);
            // Set the uid BEFORE exec so the shell inherits it
            set_uid(uid);
            char *argv[] = { "sh", 0 };
            exec("sh", argv);
            printf(2, "login: failed to exec sh\n");
            exit();
        } else {
            attempts++;
            printf(1, "\n[DENIED] Invalid credentials. Attempt %d/%d\n\n",
                   attempts, MAX_ATTEMPTS);
        }
    }

    printf(1, "[LOCKED] Too many failed attempts. Device locked.\n");
    while(1) sleep(1000);
    exit();
}
