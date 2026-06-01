#include "types.h"
#include "stat.h"
#include "user.h"

int main(int argc, char *argv[]) {
    if(argc != 4) {
        printf(2, "Usage: useradd <username> <password> <uid>\n");
        exit();
    }
    if(whoami() != 0) {
        printf(2, "useradd: permission denied (admin only)\n");
        exit();
    }
    int uid = atoi(argv[3]);
    if(useradd(argv[1], argv[2], uid) < 0)
        printf(2, "useradd: failed\n");
    else
        printf(1, "User '%s' added with uid=%d\n", argv[1], uid);
    exit();
}
