#include "types.h"
#include "stat.h"
#include "user.h"

int main(int argc, char *argv[]) {
    if(argc != 2) {
        printf(2, "Usage: userdel <username>\n");
        exit();
    }
    if(whoami() != 0) {
        printf(2, "userdel: permission denied (admin only)\n");
        exit();
    }
    if(userdel(argv[1]) < 0)
        printf(2, "userdel: failed\n");
    else
        printf(1, "User '%s' deleted\n", argv[1]);
    exit();
}
