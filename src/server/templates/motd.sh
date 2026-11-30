#!/bin/sh
# bestgate: shows at SSH login what the daily check found wrong (nothing when all is well).
# Written by `bestgate server install`; the check itself is `bestgate server check`.
f='__CHECK_FILE__'
[ -e "$f" ] || exit 0
if [ -n "$(find "$f" -mmin +2880 2>/dev/null)" ]; then
  echo "bestgate: the daily check has not run for 2 days (systemctl status __TIMER_UNIT__)"
fi
if [ -s "$f" ]; then
  tr -cd '\11\12\40-\176' < "$f" | head -n 20
fi
exit 0
