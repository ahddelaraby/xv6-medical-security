// sysperm.c — chmod and chown syscall implementations
#include "types.h"
#include "defs.h"
#include "param.h"
#include "stat.h"
#include "mmu.h"
#include "proc.h"
#include "fs.h"
#include "spinlock.h"
#include "sleeplock.h"
#include "file.h"
#include "fcntl.h"

// sys_chmod — change file permission bits
// Only file owner or admin (uid=0) can change permissions
int
sys_chmod(void)
{
    char *path;
    int mode;
    struct inode *ip;
    struct proc *p = myproc();

    if(argstr(0, &path) < 0 || argint(1, &mode) < 0)
        return -1;

    // Begin filesystem transaction before modifying inode
    begin_op();

    if((ip = namei(path)) == 0) {
        end_op();
        return -1;
    }
    ilock(ip);

    // Only owner or admin can chmod
    if(p->uid != 0 && p->uid != (int)ip->uid) {
        cprintf("[PERM] chmod denied: uid=%d on file owned by uid=%d\n",
                p->uid, ip->uid);
        audit_log(p->pid, p->uid, 0, AUDIT_PERM_DENIED);
        iunlockput(ip);
        end_op();
        return -1;
    }

    ip->mode = (uint)mode;
    iupdate(ip);  // save to disk inside transaction
    iunlockput(ip);

    // End filesystem transaction
    end_op();
    return 0;
}

// sys_chown — change file owner
// Only admin (uid=0) can reassign ownership
int
sys_chown(void)
{
    char *path;
    int new_uid;
    struct inode *ip;
    struct proc *p = myproc();

    if(argstr(0, &path) < 0 || argint(1, &new_uid) < 0)
        return -1;

    // Only admin can change ownership
    if(p->uid != 0) {
        cprintf("[PERM] chown denied: requires admin (uid=0)\n");
        audit_log(p->pid, p->uid, 0, AUDIT_PERM_DENIED);
        return -1;
    }

    // Begin filesystem transaction before modifying inode
    begin_op();

    if((ip = namei(path)) == 0) {
        end_op();
        return -1;
    }
    ilock(ip);
    ip->uid = (uint)new_uid;
    iupdate(ip);  // save to disk inside transaction
    iunlockput(ip);

    // End filesystem transaction
    end_op();
    return 0;
}
