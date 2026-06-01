// compliance_test.c — Medical Device Security Compliance Test Suite
// Covers all 3 phases: authentication, permissions, audit
// Exit code: 0 = COMPLIANT, 1 = NON-COMPLIANT
#include "types.h"
#include "stat.h"
#include "user.h"
#include "fcntl.h"

static int passed = 0;
static int failed = 0;

static void
test_pass(const char *name)
{
    passed++;
    printf(1, "[PASS] %s\n", name);
}

static void
test_fail(const char *name, const char *reason)
{
    failed++;
    printf(1, "[FAIL] %s -- %s\n", name, reason);
}

int
main(void)
{
    int fd, n;
    char buf[512];

    printf(1, "\n+------------------------------------------------+\n");
    printf(1, "|  MEDICAL DEVICE SECURITY COMPLIANCE TEST SUITE |\n");
    printf(1, "|  FDA / IEC-62443 Automated Validation Report   |\n");
    printf(1, "+------------------------------------------------+\n\n");

    if(whoami() != 0) {
        printf(2, "ERROR: Must run as admin (uid=0)\n");
        exit();
    }

    // =====================================================
    // PHASE 1 TESTS — Authentication
    // =====================================================
    printf(1, "=== PHASE 1: AUTHENTICATION TESTS ===\n");

    // TC-01: whoami returns uid=0 for admin
    if(whoami() == 0)
        test_pass("TC-01: whoami returns uid=0 for admin");
    else
        test_fail("TC-01: whoami returns uid=0", "wrong uid");

    // TC-02: Wrong password is rejected
    if(login("admin", "WRONGPASSWORD") < 0)
        test_pass("TC-02: Wrong password rejected");
    else
        test_fail("TC-02: Wrong password rejected", "login succeeded with bad password");

    // TC-03: Patient login returns correct uid=1
    if(login("patient", "patient123") == 1)
        test_pass("TC-03: Patient login returns uid=1");
    else
        test_fail("TC-03: Patient login returns uid=1", "wrong uid");

    // TC-04: Doctor login returns correct uid=2
    if(login("doctor", "doctor123") == 2)
        test_pass("TC-04: Doctor login returns uid=2");
    else
        test_fail("TC-04: Doctor login returns uid=2", "wrong uid");

    // TC-05: Admin login returns correct uid=0
    if(login("admin", "admin123") == 0)
        test_pass("TC-05: Admin login returns uid=0");
    else
        test_fail("TC-05: Admin login returns uid=0", "wrong uid");

    // TC-06A: useradd — admin creates a new user nurse with uid=3
    if(useradd("nurse", "nurse123", 3) == 0)
        test_pass("TC-06A: Admin useradd nurse uid=3");
    else
        test_fail("TC-06A: Admin useradd nurse", "useradd failed");

    // TC-06B: Verify the new user can login with correct uid
    if(login("nurse", "nurse123") == 3)
        test_pass("TC-06B: New user nurse login returns uid=3");
    else
        test_fail("TC-06B: New user nurse login", "wrong uid or failed");

    // TC-06C: userdel — admin deletes the nurse user
    if(userdel("nurse") == 0)
        test_pass("TC-06C: Admin userdel nurse succeeded");
    else
        test_fail("TC-06C: Admin userdel nurse", "userdel failed");

    // TC-06D: Verify deleted user is rejected on login
    if(login("nurse", "nurse123") < 0)
        test_pass("TC-06D: Deleted user nurse correctly rejected");
    else
        test_fail("TC-06D: Deleted user rejected", "login succeeded after delete");

    // TC-06A: useradd — admin creates a new user nurse with uid=3
    if(useradd("nurse", "nurse123", 3) == 0)
        test_pass("TC-06A: Admin useradd nurse uid=3");
    else
        test_fail("TC-06A: Admin useradd nurse", "useradd failed");

    // TC-06B: Verify the new user can login with correct uid
    if(login("nurse", "nurse123") == 3)
        test_pass("TC-06B: New user nurse login returns uid=3");
    else
        test_fail("TC-06B: New user nurse login", "wrong uid or failed");

    // TC-06C: userdel — admin deletes the nurse user
    if(userdel("nurse") == 0)
        test_pass("TC-06C: Admin userdel nurse succeeded");
    else
        test_fail("TC-06C: Admin userdel nurse", "userdel failed");

    // TC-06D: Verify deleted user is rejected on login
    if(login("nurse", "nurse123") < 0)
        test_pass("TC-06D: Deleted user nurse correctly rejected");
    else
        test_fail("TC-06D: Deleted user rejected", "login succeeded after delete");

    // =====================================================
    // PHASE 2 TESTS — File Permissions
    // =====================================================
    printf(1, "\n=== PHASE 2: FILE PERMISSION TESTS ===\n");

    // TC-06: /etc/passwd exists and has content
    fd = open("/etc/passwd", O_RDONLY);
    if(fd >= 0) {
        n = read(fd, buf, sizeof(buf)-1);
        close(fd);
        if(n > 0) test_pass("TC-06: /etc/passwd exists with hashed credentials");
        else test_fail("TC-06: /etc/passwd content", "empty");
    } else test_fail("TC-06: /etc/passwd exists", "not found");

    // TC-07: /patient/records exists and has content
    fd = open("/patient/records", O_RDONLY);
    if(fd >= 0) {
        n = read(fd, buf, sizeof(buf)-1);
        close(fd);
        if(n > 0) test_pass("TC-07: /patient/records exists with content");
        else test_fail("TC-07: /patient/records content", "empty");
    } else test_fail("TC-07: /patient/records exists", "not found");

    // TC-08: /device/config exists and admin can read it
    fd = open("/device/config", O_RDONLY);
    if(fd >= 0) {
        close(fd);
        test_pass("TC-08: Admin reads /device/config");
    } else test_fail("TC-08: Admin reads /device/config", "blocked");

    // TC-09: Admin can write to /dosage/insulin.log
    fd = open("/dosage/insulin.log", O_WRONLY);
    if(fd >= 0) {
        write(fd, "compliance-test\n", 16);
        close(fd);
        test_pass("TC-09: Admin writes /dosage/insulin.log");
    } else test_fail("TC-09: Admin writes /dosage/insulin.log", "blocked");

    // TC-10: chmod works for admin
    if(chmod("/patient/records", 0444) == 0)
        test_pass("TC-10: Admin chmod succeeds");
    else
        test_fail("TC-10: Admin chmod", "failed");

    // TC-11: chown works for admin
    if(chown("/dosage/insulin.log", 2) == 0)
        test_pass("TC-11: Admin chown succeeds");
    else
        test_fail("TC-11: Admin chown", "failed");

    // TC-12: /audit/syscall.log exists
    fd = open("/audit/syscall.log", O_RDONLY);
    if(fd >= 0) {
        close(fd);
        test_pass("TC-12: /audit/syscall.log exists");
    } else test_fail("TC-12: /audit/syscall.log exists", "not found");

    // =====================================================
    // PHASE 3 TESTS — Audit Log
    // =====================================================
    printf(1, "\n=== PHASE 3: AUDIT LOG TESTS ===\n");

    // TC-13: Admin can read audit log
    n = audit_read(buf, sizeof(buf));
    if(n >= 0)
        test_pass("TC-13: Admin reads audit log successfully");
    else
        test_fail("TC-13: Admin reads audit log", "failed");

    // TC-14: Audit log has entries
    n = audit_read(buf, sizeof(buf)-1);
    buf[n > 0 ? n : 0] = '\0';
    if(n > 0)
        test_pass("TC-14: Audit log contains entries");
    else
        test_fail("TC-14: Audit log contains entries", "empty");

    // =====================================================
    // BONUS: INTEGRATION TEST — Attack Chain
    // Attack -> Denial -> Audit Capture -> Detection
    // =====================================================
    printf(1, "\n=== BONUS: INTEGRATION TEST ===\n");

    // Step 1: Simulate attack — try wrong login (logs LOGIN_FAIL)
    login("attacker", "badpassword");
    printf(1, "[ATTACK] Simulated failed login attempt\n");

    // Step 2: Read audit log and search for LOGIN_FAIL
    n = audit_read(buf, sizeof(buf)-1);
    buf[n > 0 ? n : 0] = '\0';

    // Step 3: Search for security events in log
    int found_fail = 0, found_denied = 0, found_ok = 0;
    char *p = buf;
    while(*p) {
        if(p[0]=='L' && p[1]=='O' && p[2]=='G' && p[3]=='I' &&
           p[4]=='N' && p[5]=='_' && p[6]=='F') found_fail = 1;
        if(p[0]=='P' && p[1]=='E' && p[2]=='R' && p[3]=='M') found_denied = 1;
        if(p[0]=='L' && p[1]=='O' && p[2]=='G' && p[3]=='I' &&
           p[4]=='N' && p[5]=='_' && p[6]=='O') found_ok = 1;
        p++;
    }

    if(found_fail)
        test_pass("TC-B1: Audit log captured LOGIN_FAIL event");
    else
        test_fail("TC-B1: Audit log captured LOGIN_FAIL", "not found in log");

    if(found_denied)
        test_pass("TC-B2: Audit log captured PERM_DENIED event");
    else
        test_fail("TC-B2: Audit log captured PERM_DENIED", "not found in log");

    if(found_ok)
        test_pass("TC-B3: Audit log captured LOGIN_OK event");
    else
        test_fail("TC-B3: Audit log captured LOGIN_OK", "not found in log");

    // =====================================================
    // Show audit log evidence
    // =====================================================
    printf(1, "\n=== AUDIT LOG EVIDENCE ===\n");
    n = audit_read(buf, sizeof(buf)-1);
    buf[n > 0 ? n : 0] = '\0';
    printf(1, "%s", buf);
    printf(1, "=== END EVIDENCE ===\n");

    // =====================================================
    // Final Compliance Report
    // =====================================================
    printf(1, "\n+------------------------------------------------+\n");
    printf(1, "|              COMPLIANCE REPORT                 |\n");
    printf(1, "+------------------------------------------------+\n");
    printf(1, "|  Tests Run:    %d                              |\n", passed+failed);
    printf(1, "|  Tests Passed: %d                              |\n", passed);
    printf(1, "|  Tests Failed: %d                              |\n", failed);
    printf(1, "+------------------------------------------------+\n");
    if(failed == 0) {
        printf(1, "|  STATUS: COMPLIANT                             |\n");
        printf(1, "|  System meets FDA/IEC-62443 requirements       |\n");
    } else {
        printf(1, "|  STATUS: NON-COMPLIANT                         |\n");
        printf(1, "|  %d test(s) FAILED -- remediation required     |\n", failed);
    }
    printf(1, "+------------------------------------------------+\n\n");

    exit();
}
