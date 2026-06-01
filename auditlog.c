// auditlog.c — display the kernel audit log
// Only works if you are logged in as admin (uid=0)
#include "types.h"
#include "stat.h"
#include "user.h"

int
main(void)
{
    int uid = whoami();

    // Only admin can read the audit log
    if(uid != 0) {
        printf(2, "auditlog: permission denied (uid=%d, requires uid=0)\n", uid);
        exit();
    }

    // Use a smaller buffer to avoid stack overflow in xv6
    char buf[2048];
    int n = audit_read(buf, sizeof(buf) - 1);
    if(n < 0) {
        printf(2, "auditlog: kernel returned error\n");
        exit();
    }
    buf[n] = '\0';

    printf(1, "=== SYSCALL AUDIT LOG (%d bytes) ===\n", n);
    printf(1, "%s", buf);
    printf(1, "=== END OF AUDIT LOG ===\n");
    exit();
}
