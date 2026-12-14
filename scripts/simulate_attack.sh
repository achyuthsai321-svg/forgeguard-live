#!/usr/bin/env bash
# Safe detection demonstration: command text is observable, but no connection or shell execution occurs.
set -euo pipefail
echo "Creating a process whose argument contains a detection marker for five seconds."
bash -c 'sleep 5' "demo /dev/tcp/127.0.0.1/4444" &
wait
echo "No network connection was created."
