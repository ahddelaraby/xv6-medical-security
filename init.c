// init.c — The initial user-level program
// Modified for medical device security: spawns login instead of shell directly
#include "types.h"
#include "stat.h"
#include "user.h"
#include "fcntl.h"

// === MEDICAL SECURITY: launch login gate instead of shell directly ===
char *argv[] = { "login", 0 };
// === END MEDICAL SECURITY ===

int
main(void)
{
  int pid, wpid;

  // Open the console for input/output
  if(open("console", O_RDWR) < 0){
    mknod("console", 1, 1);
    open("console", O_RDWR);
  }
  dup(0);  // stdout
  dup(0);  // stderr

  for(;;){
    // === MEDICAL SECURITY: spawn login instead of sh ===
    // Shell is only accessible after successful authentication
    printf(1, "init: starting login\n");
    pid = fork();
    if(pid < 0){
      printf(1, "init: fork failed\n");
      exit();
    }
    if(pid == 0){
      exec("login", argv);
      printf(1, "init: exec login failed\n");
      exit();
    }
    // === END MEDICAL SECURITY ===

    while((wpid=wait()) >= 0 && wpid != pid)
      printf(1, "zombie!\n");
  }
}
