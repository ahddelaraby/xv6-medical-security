// test_perms.c — tests file permission edge cases
#include "types.h"
#include "stat.h"
#include "user.h"
#include "fcntl.h"

int
main(void)
{
    int uid = whoami();
    int fd;

    printf(1, "\n=== Permission Tests (uid=%d) ===\n\n", uid);

    fd = open("/device/config", O_RDONLY);
    printf(1, "  /device/config  read  as uid=%d: %s\n",
           uid, fd >= 0 ? "ALLOWED" : "BLOCKED");
    if(fd >= 0) close(fd);

    fd = open("/patient/records", O_RDONLY);
    printf(1, "  /patient/records read  as uid=%d: %s\n",
           uid, fd >= 0 ? "ALLOWED" : "BLOCKED");
    if(fd >= 0) close(fd);

    fd = open("/patient/records", O_WRONLY);
    printf(1, "  /patient/records write as uid=%d: %s\n",
           uid, fd >= 0 ? "ALLOWED" : "BLOCKED");
    if(fd >= 0) close(fd);

    fd = open("/dosage/insulin.log", O_WRONLY);
    printf(1, "  /dosage/insulin.log write as uid=%d: %s\n",
           uid, fd >= 0 ? "ALLOWED" : "BLOCKED");
    if(fd >= 0) close(fd);

    printf(1, "\n=== Done ===\n");
    exit();
}
