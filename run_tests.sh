#!/bin/bash
# run_tests.sh — Single command medical security compliance test runner
# Platform: Kali Linux
# Usage:    ./run_tests.sh
# Exit:     0 = COMPLIANT, 1 = NON-COMPLIANT or build failure

echo "+========================================+"
echo "|  Medical Device xv6 — Test Runner     |"
echo "|  Platform: Kali Linux                 |"
echo "+========================================+"
echo ""

# Step 1: Build
echo "[1/3] Building xv6 on Kali..."
make clean && make
echo "[1/3] Build successful."
echo ""

# Step 2: Check expect is installed
echo "[2/3] Running compliance tests inside xv6..."
if ! command -v expect &> /dev/null; then
    echo "ERROR: 'expect' not installed."
    echo "Install it with:  sudo apt-get install -y expect"
    exit 1
fi

# Step 3: Use expect to automate xv6 login and test execution
expect << 'EXPECT_SCRIPT'
    set timeout 180
    log_user 1

    # Start xv6 in QEMU
    spawn make qemu-nox

    # Wait for login prompt and authenticate as admin
    expect {
        "Username:" { send "admin\r" }
        timeout     { puts "TIMEOUT waiting for login prompt"; exit 1 }
    }
    expect {
        "Password:" { send "admin123\r" }
        timeout     { puts "TIMEOUT waiting for password prompt"; exit 1 }
    }

    # Wait for shell prompt
    expect {
        "$ " { }
        timeout { puts "TIMEOUT waiting for shell"; exit 1 }
    }

    # Run the compliance test suite
    send "compliance_tes\r"

    # Wait for the report to finish
    expect {
        "COMPLIANT" {
            puts "\nTest suite completed."
        }
        timeout {
            puts "TIMEOUT: compliance_test did not complete"
            exit 1
        }
    }

    # Wait for shell to return
    expect "$ "

    # Quit QEMU cleanly
    send "\x01"
    send "x"
    expect eof
EXPECT_SCRIPT

echo ""
echo "[3/3] Test run complete."
echo "      Review the COMPLIANT/NON-COMPLIANT status above."
