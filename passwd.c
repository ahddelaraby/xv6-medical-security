#include "types.h"
#include "stat.h"
#include "user.h"

int main(int argc, char *argv[]) {
    if(argc != 3) {
        printf(2, "Usage: passwd <username> <newpassword>\n");
        exit();
    }
    if(passwd(argv[1], argv[2]) < 0)
        printf(2, "passwd: failed\n");
    else
        printf(1, "Password changed for '%s'\n", argv[1]);
    exit();
}
