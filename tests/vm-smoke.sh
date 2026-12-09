#!/bin/sh
# vm-smoke.sh - runs the appliance health check (/usr/local/sbin/esetlog-smoke, also "esetlog doctor")
# Run ON the appliance as root; kept for scripts that call tests/vm-smoke.sh.
exec /usr/local/sbin/esetlog-smoke "$@"
