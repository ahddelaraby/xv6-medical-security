#include "types.h"
#include "stat.h"
#include "user.h"

int main(int argc, char *argv[]) {
    if(argc != 3) {
        printf(2, "Usage: chown <path> <uid>\n");
        exit();
    }
    int uid = atoi(argv[2]);
    if(chown(argv[1], uid) < 0)
        printf(2, "chown: failed\n");
    else
        printf(1, "chown: %s owner changed to uid=%d\n", argv[1], uid);
    exit();
}
