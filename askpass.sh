#!/bin/sh
# ssh runs this to get the password, which exists only in this process's environment.
printf '%s\n' "$LAB_SSH_PASS"
