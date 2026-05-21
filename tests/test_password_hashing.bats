#!/usr/bin/env bats
# Tests for password hashing scheme compatibility between Makefile and Dovecot.
# Dovecot is configured with default_pass_scheme = SHA512-CRYPT; hashes stored
# in the DB must use that scheme or authentication will silently fail.

setup() {
    command -v doveadm >/dev/null 2>&1 || skip "doveadm not installed"
}

@test "doveadm generates SHA512-CRYPT hash starting with \$6\$" {
    hash=$(doveadm pw -s SHA512-CRYPT -p 'testpassword' | sed 's/{SHA512-CRYPT}//')
    [[ "$hash" == '$6$'* ]]
}

@test "SHA512-CRYPT hash can be verified by doveadm" {
    password="hunter2"
    hash=$(doveadm pw -s SHA512-CRYPT -p "$password" | sed 's/{SHA512-CRYPT}//')
    result=$(doveadm pw -t "{SHA512-CRYPT}${hash}" -p "$password" 2>&1)
    [[ "$result" == *"(verified)"* ]]
}

@test "DES-crypt hash (old ENCRYPT() output) fails SHA512-CRYPT verification" {
    # MariaDB ENCRYPT() without a salt produces a 13-char DES-crypt hash.
    # Simulate one — it must NOT verify as SHA512-CRYPT.
    des_hash="aBcDeFgHiJkLm"
    result=$(doveadm pw -t "{SHA512-CRYPT}${des_hash}" -p "anypassword" 2>&1)
    [[ "$result" != *"(verified)"* ]]
}

@test "SHA512-CRYPT hash is not a 13-char DES-crypt token" {
    hash=$(doveadm pw -s SHA512-CRYPT -p 'testpassword' | sed 's/{SHA512-CRYPT}//')
    # DES-crypt hashes are exactly 13 characters; SHA512-CRYPT are >90 chars
    [ "${#hash}" -gt 13 ]
}

@test "wrong password does not verify against SHA512-CRYPT hash" {
    hash=$(doveadm pw -s SHA512-CRYPT -p 'correctpassword' | sed 's/{SHA512-CRYPT}//')
    result=$(doveadm pw -t "{SHA512-CRYPT}${hash}" -p "wrongpassword" 2>&1)
    [[ "$result" != *"(verified)"* ]]
}
