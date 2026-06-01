// audit.c — kernel security audit ring buffer
// Records all security events: logins, denials, and syscalls
// Only admin (uid=0) can read the log via audit_read syscall
#include "types.h"
#include "defs.h"
#include "param.h"
#include "mmu.h"
#include "proc.h"
#include "spinlock.h"
#include "x86.h"

#define AUDIT_BUF_SIZE 512  // maximum number of log entries stored

// Structure representing one audit log entry
struct audit_entry {
    int  pid;    // process ID of the caller
    int  uid;    // user ID of the caller
    uint eip;    // instruction pointer at time of event
    int  event;  // event type (login, denied, syscall, etc.)
    uint tick;   // kernel tick counter used as timestamp
};

// The ring buffer stored in kernel memory
// When full, oldest entries are overwritten automatically
static struct audit_entry audit_buf[AUDIT_BUF_SIZE];
static int audit_head  = 0;  // index of next write position
static int audit_count = 0;  // total entries ever written
static struct spinlock audit_lock;  // prevents race conditions
static int audit_ready = 0;  // 1 after audit_init() is called

// audit_init — initialize the ring buffer
// Must be called from main() before any processes start
void
audit_init(void)
{
    initlock(&audit_lock, "audit");       // initialize the spinlock
    memset(audit_buf, 0, sizeof(audit_buf)); // clear the buffer
    audit_head  = 0;
    audit_count = 0;
    audit_ready = 1;  // mark as ready to use
}

// audit_log — write one security event to the ring buffer
// Called from login, permission checks, and trap handler
void
audit_log(int pid, int uid, uint eip, int event)
{
    if(!audit_ready) return;  // don't log before initialization

    acquire(&audit_lock);  // lock to prevent concurrent writes
    struct audit_entry *e = &audit_buf[audit_head];
    e->pid   = pid;
    e->uid   = uid;
    e->eip   = eip;
    e->event = event;
    e->tick  = ticks;  // current kernel time
    // Move head forward, wrapping around when buffer is full
    audit_head  = (audit_head + 1) % AUDIT_BUF_SIZE;
    audit_count++;
    release(&audit_lock);  // release lock after writing
}

// sys_audit_read — copy audit log entries to userspace as text
// Returns -1 (EPERM) if caller is not admin
// This is the root-only security gate for reading the log
int
sys_audit_read(void)
{
    char *ubuf;
    int maxn;
    struct proc *p = myproc();

    if(argptr(0, &ubuf, 1) < 0 || argint(1, &maxn) < 0)
        return -1;

    // Only admin (uid=0) is allowed to read the audit log
    if(p->uid != 0) {
        cprintf("[AUDIT] EPERM: uid=%d attempted audit_read\n", p->uid);
        audit_log(p->pid, p->uid, 0, AUDIT_PERM_DENIED);
        return -1;
    }

    acquire(&audit_lock);

    // Calculate how many entries to read and where to start
    int entries = audit_count < AUDIT_BUF_SIZE ? audit_count : AUDIT_BUF_SIZE;
    int start   = (audit_count > AUDIT_BUF_SIZE) ? audit_head : 0;
    int written = 0;
    int i;

    for(i = 0; i < entries && written < maxn - 100; i++) {
        struct audit_entry *e = &audit_buf[(start + i) % AUDIT_BUF_SIZE];

        // Convert event type number to human-readable name
        const char *evname;
        if(e->event == AUDIT_SYSCALL)          evname = "SYSCALL";
        else if(e->event == AUDIT_LOGIN_FAIL)  evname = "LOGIN_FAIL";
        else if(e->event == AUDIT_PERM_DENIED) evname = "PERM_DENIED";
        else if(e->event == AUDIT_LOGIN_OK)    evname = "LOGIN_OK";
        else                                   evname = "UNKNOWN";

        // Build the log line manually
        // Format: [TICK=X PID=X UID=X EVENT=X]
        // We build it manually because xv6 kernel has no snprintf
        char line[128];
        int ll = 0;

        // Append TICK
        memmove(line+ll, "[TICK=", 6); ll+=6;
        uint tv = e->tick; char tb[12]; int ti=11; tb[ti]='\0';
        do { tb[--ti]='0'+tv%10; tv/=10; } while(tv>0);
        int tl=11-ti; memmove(line+ll,tb+ti,tl); ll+=tl;

        // Append PID
        memmove(line+ll," PID=",5); ll+=5;
        int pv=e->pid; char pb[12]; int pi=11; pb[pi]='\0';
        int neg=(pv<0); if(neg) pv=-pv;
        do { pb[--pi]='0'+pv%10; pv/=10; } while(pv>0);
        if(neg) pb[--pi]='-';
        int pl=11-pi; memmove(line+ll,pb+pi,pl); ll+=pl;

        // Append UID
        memmove(line+ll," UID=",5); ll+=5;
        int uv=e->uid; char ub[12]; int ui=11; ub[ui]='\0';
        int uneg=(uv<0); if(uneg) uv=-uv;
        do { ub[--ui]='0'+uv%10; uv/=10; } while(uv>0);
        if(uneg) ub[--ui]='-';
        int ul=11-ui; memmove(line+ll,ub+ui,ul); ll+=ul;

        // Append EVENT name
        memmove(line+ll," EVENT=",7); ll+=7;
        int el=strlen(evname); memmove(line+ll,evname,el); ll+=el;
        memmove(line+ll,"]\n",2); ll+=2;

        // Stop if we would exceed the output buffer
        if(written + ll >= maxn) break;
        memmove(ubuf + written, line, ll);
        written += ll;
    }

    release(&audit_lock);
    return written;  // return number of bytes written
}
