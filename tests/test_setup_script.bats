#!/usr/bin/env bats
# Structural tests for setup_email_server.sh.
# These verify ordering and content invariants without executing the script.

SCRIPT="$BATS_TEST_DIRNAME/../setup_email_server.sh"

@test "script passes bash syntax check" {
    bash -n "$SCRIPT"
}

@test "useradd appears before chown -R vmail in script" {
    useradd_line=$(grep -n "^useradd" "$SCRIPT" | head -1 | cut -d: -f1)
    chown_vmail_line=$(grep -n "chown -R \$VMAIL_USER" "$SCRIPT" | head -1 | cut -d: -f1)
    [ -n "$useradd_line" ]
    [ -n "$chown_vmail_line" ]
    [ "$useradd_line" -lt "$chown_vmail_line" ]
}

@test "groupadd appears before chown -R vmail in script" {
    groupadd_line=$(grep -n "^groupadd" "$SCRIPT" | head -1 | cut -d: -f1)
    chown_vmail_line=$(grep -n "chown -R \$VMAIL_USER" "$SCRIPT" | head -1 | cut -d: -f1)
    [ -n "$groupadd_line" ]
    [ -n "$chown_vmail_line" ]
    [ "$groupadd_line" -lt "$chown_vmail_line" ]
}

@test "UFW does not open plaintext IMAP port 143" {
    run grep "ufw allow 143" "$SCRIPT"
    [ "$status" -ne 0 ]
}

@test "UFW still opens IMAPS port 993" {
    grep -q "ufw allow 993" "$SCRIPT"
}

@test "sieve script does not contain broken not-flagged-Seen rule" {
    run grep "not flagged" "$SCRIPT"
    [ "$status" -ne 0 ]
}

@test "sieve script only requires modules it uses" {
    # After removing the imap4flags rule, imap4flags require should also be gone
    run grep 'imap4flags' "$SCRIPT"
    [ "$status" -ne 0 ]
}

@test "sieve spam rule is still present" {
    grep -q 'X-Spam-Flag' "$SCRIPT"
}
