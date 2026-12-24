#!/bin/bash
# Root is needed only for tcpdump. Case files are handed back to your user on exit.
cd "$(dirname "$0")" || exit 1
sudo -E env "XAUTHORITY=${XAUTHORITY:-$HOME/.Xauthority}" python3 app.py
[ -d cases ] && sudo chown -R "$(id -u):$(id -g)" cases
