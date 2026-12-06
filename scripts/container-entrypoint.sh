#!/bin/sh
# Container entrypoint: hand the audit directory to an unprivileged user, then drop root before starting the broker.
# If that is impossible (e.g. a read-only or foreign-owned mount we may not chown), keep running as root rather than
# lose the audit log, and say so loudly.
set -eu
AUDIT_DIR="$(dirname "${ZT_AUDIT_LOG:-/audit/audit.jsonl}")"
mkdir -p "$AUDIT_DIR" /var/lib/ztbroker/keys
if [ "$(id -u)" = "0" ]; then
  if chown -R ztb:ztb "$AUDIT_DIR" /var/lib/ztbroker 2>/dev/null; then
    exec setpriv --reuid=ztb --regid=ztb --init-groups -- env HOME=/home/ztb \
      /app/.venv/bin/sentinel broker --module "$BROKER_MODULE"
  fi
  echo "ztbroker: WARNING running as root (could not hand $AUDIT_DIR to the unprivileged user)" >&2
fi
exec /app/.venv/bin/sentinel broker --module "$BROKER_MODULE"
