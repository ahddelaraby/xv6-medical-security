// sysauth.c — kernel authentication syscall implementations
// All login and user management logic lives here in the kernel
// so no userspace program can bypass or fake authentication
#include "types.h"
#include "defs.h"
#include "param.h"
#include "stat.h"
#include "mmu.h"
#include "proc.h"
#include "spinlock.h"
#include "sleeplock.h"
#include "fs.h"
#include "file.h"
#include "fcntl.h"
#include "hash.h"

// katoi — kernel version of atoi
// Standard atoi is not available in kernel space
static int
katoi(const char *s)
{
    int n = 0;
    int neg = 0;
    if(*s == '-') { neg = 1; s++; }
    while(*s >= '0' && *s <= '9')
        n = n * 10 + (*s++ - '0');
    return neg ? -n : n;
}

// find_user — searches /etc/passwd for a username
// Returns 1 if found, fills uid/gid/hash_out
// Returns 0 if user does not exist
static int
find_user(const char *name, int *uid_out, int *gid_out, uint *hash_out)
{
    struct inode *ip;
    char buf[512];
    int n;

    ip = namei("/etc/passwd");
    if(ip == 0) return 0;

    ilock(ip);
    n = readi(ip, buf, 0, sizeof(buf) - 1);
    iunlockput(ip);
    if(n <= 0) return 0;
    buf[n] = '\0';

    char *line = buf;
    while(*line) {
        char *end = line;
        while(*end && *end != '\n') end++;
        char saved = *end;
        *end = '\0';

        char *p = line;
        char *fields[4];
        int fc = 0;
        fields[fc++] = p;
        while(*p && fc < 4) {
            if(*p == ':') { *p = '\0'; fields[fc++] = p + 1; }
            p++;
        }

        if(fc == 4 && strncmp(fields[0], name, 31) == 0) {
            *uid_out  = katoi(fields[1]);
            *gid_out  = katoi(fields[2]);
            *hash_out = (uint)katoi(fields[3]);
            return 1;
        }

        *end = saved;
        line = (*end) ? end + 1 : end;
    }
    return 0;
}

// sys_whoami — returns the uid of the calling process
int
sys_whoami(void)
{
    return myproc()->uid;
}

// sys_login — validates credentials and sets process uid/gid
// Returns uid on success, -1 on failure
int
sys_login(void)
{
    char *name, *password;
    if(argstr(0, &name) < 0 || argstr(1, &password) < 0)
        return -1;

    int uid, gid;
    uint stored_hash;

    if(!find_user(name, &uid, &gid, &stored_hash)) {
        audit_log(myproc()->pid, -1, 0, AUDIT_LOGIN_FAIL);
        cprintf("[AUTH] Login failed: unknown user '%s'\n", name);
        return -1;
    }

    uint input_hash = hash_password(password);
    if(input_hash != stored_hash) {
        audit_log(myproc()->pid, -1, 0, AUDIT_LOGIN_FAIL);
        cprintf("[AUTH] Login failed: wrong password for '%s'\n", name);
        return -1;
    }

    struct proc *p = myproc();
    p->uid = uid;
    p->gid = gid;
    p->authenticated = 1;
    audit_log(p->pid, uid, 0, AUDIT_LOGIN_OK);
    cprintf("[AUTH] Login OK: user '%s' uid=%d\n", name, uid);
    return uid;
}

// sys_useradd — adds a new user to /etc/passwd
// Only admin (uid=0) is allowed to call this
int
sys_useradd(void)
{
    char *name, *password;
    int uid;
    if(argstr(0, &name) < 0 || argstr(1, &password) < 0 || argint(2, &uid) < 0)
        return -1;

    if(myproc()->uid != 0) {
        cprintf("[AUTH] useradd denied: uid=%d is not admin\n", myproc()->uid);
        return -1;
    }

    uint h = hash_password(password);

    // begin_op/end_op required for any disk write in xv6
    begin_op();
    struct inode *ip = namei("/etc/passwd");
    if(ip == 0) { end_op(); return -1; }
    ilock(ip);

    char entry[128];
    int len = 0;
    memmove(entry, name, strlen(name));
    len = strlen(name);
    entry[len++] = ':';
    int u = uid;
    char ubuf[12]; int ui = 11; ubuf[ui] = '\0';
    do { ubuf[--ui] = '0' + (u % 10); u /= 10; } while(u > 0);
    int ulen = 11 - ui;
    memmove(entry + len, ubuf + ui, ulen); len += ulen;
    entry[len++] = ':';
    memmove(entry + len, ubuf + ui, ulen); len += ulen;
    entry[len++] = ':';
    uint hv = h;
    char hbuf[12]; int hi = 11; hbuf[hi] = '\0';
    do { hbuf[--hi] = '0' + (hv % 10); hv /= 10; } while(hv > 0);
    int hlen = 11 - hi;
    memmove(entry + len, hbuf + hi, hlen); len += hlen;
    entry[len++] = '\n';

    writei(ip, entry, ip->size, len);
    iupdate(ip);
    iunlockput(ip);
    end_op();
    return 0;
}

// sys_userdel — removes a user from /etc/passwd
// Only admin (uid=0) is allowed to call this
int
sys_userdel(void)
{
    char *name;
    if(argstr(0, &name) < 0) return -1;
    if(myproc()->uid != 0) return -1;

    begin_op();
    struct inode *ip = namei("/etc/passwd");
    if(ip == 0) { end_op(); return -1; }
    ilock(ip);

    char buf[512], out[512];
    int n = readi(ip, buf, 0, sizeof(buf) - 1);
    buf[n] = '\0';

    int outlen = 0, namelen = strlen(name);
    char *line = buf;
    while(*line) {
        char *end = line;
        while(*end && *end != '\n') end++;
        char saved = *end; *end = '\0';

        if(!(strncmp(line, name, namelen) == 0 && line[namelen] == ':')) {
            int ll = strlen(line);
            memmove(out + outlen, line, ll);
            outlen += ll;
            out[outlen++] = '\n';
        }
        *end = saved;
        line = (*end) ? end + 1 : end;
    }

    ip->size = 0;
    writei(ip, out, 0, outlen);
    iupdate(ip);
    iunlockput(ip);
    end_op();
    return 0;
}

// sys_passwd — changes a user's password
// Only the user themselves or admin can change a password
int
sys_passwd(void)
{
    char *name, *newpass;
    if(argstr(0, &name) < 0 || argstr(1, &newpass) < 0) return -1;

    struct proc *p = myproc();
    int uid_found, gid_found;
    uint old_hash;

    if(!find_user(name, &uid_found, &gid_found, &old_hash)) return -1;
    if(p->uid != 0 && p->uid != uid_found) return -1;

    uint new_hash = hash_password(newpass);

    begin_op();
    struct inode *ip = namei("/etc/passwd");
    if(ip == 0) { end_op(); return -1; }
    ilock(ip);

    char buf[512], out[512];
    int n = readi(ip, buf, 0, sizeof(buf)-1);
    buf[n] = '\0';

    int outlen = 0, namelen = strlen(name);
    char *line = buf;
    while(*line) {
        char *end = line;
        while(*end && *end != '\n') end++;
        char saved = *end; *end = '\0';

        if(strncmp(line, name, namelen) == 0 && line[namelen] == ':') {
            memmove(out + outlen, name, namelen); outlen += namelen;
            out[outlen++] = ':';
            char tbuf[32]; int ti = 31; tbuf[ti] = '\0';
            int tv = uid_found;
            do { tbuf[--ti] = '0' + tv%10; tv/=10; } while(tv>0);
            int tl = 31-ti;
            memmove(out+outlen, tbuf+ti, tl); outlen+=tl;
            out[outlen++] = ':';
            memmove(out+outlen, tbuf+ti, tl); outlen+=tl;
            out[outlen++] = ':';
            uint hv = new_hash; char hb[32]; int hi=31; hb[hi]='\0';
            do { hb[--hi]='0'+hv%10; hv/=10; } while(hv>0);
            int hl=31-hi;
            memmove(out+outlen, hb+hi, hl); outlen+=hl;
            out[outlen++] = '\n';
        } else {
            int ll = strlen(line);
            memmove(out + outlen, line, ll);
            outlen += ll;
            out[outlen++] = '\n';
        }
        *end = saved;
        line = (*end) ? end + 1 : end;
    }

    ip->size = 0;
    writei(ip, out, 0, outlen);
    iupdate(ip);
    iunlockput(ip);
    end_op();
    return 0;
}
// sys_set_uid — sets the uid of the current process
// Called by login before exec-ing the shell
int
sys_set_uid(void)
{
    int uid;
    if(argint(0, &uid) < 0) return -1;
    myproc()->uid = uid;
    myproc()->gid = uid;
    return 0;
}
