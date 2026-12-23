#!/bin/sh
# Creates deploy/.env from .env.example, with every ChangeMe replaced by a random value:
# UUIDv4 for the admin token and connector ids, base64 for the encryption key, hex for the rest.
# Runs on Linux and macOS with the standard tools. It never overwrites an existing .env.
set -eu
cd "$(dirname "$0")"
if [ -e .env ]; then echo ".env already exists: delete it first to create a new one." >&2; exit 1; fi

hex() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
b64() { head -c 32 /dev/urandom | base64 | tr -d '\n'; }
uuid() {
  if [ -r /proc/sys/kernel/random/uuid ]; then cat /proc/sys/kernel/random/uuid
  elif command -v uuidgen >/dev/null 2>&1; then uuidgen | tr 'A-Z' 'a-z'
  else python3 -c 'import uuid; print(uuid.uuid4())'; fi
}

umask 077
tr -d '\r' < .env.example | while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    *=ChangeMe*) ;;
    *) printf '%s\n' "$line"; continue ;;
  esac
  key=${line%%=*}
  case "$key" in
    OPENCTI_ADMIN_TOKEN|CONNECTOR_*_ID) value=$(uuid) ;;
    OPENCTI_ENCRYPTION_KEY) value=$(b64) ;;
    *) value=$(hex) ;;
  esac
  printf '%s=%s\n' "$key" "$value"
done > .env
chmod 600 .env

# watch.yaml holds no secret, and the worker container (another user) must read it.
[ -e watch.yaml ] || { cp watch.docker.yaml watch.yaml && chmod 644 watch.yaml; }

get() { sed -n "s/^$1=//p" .env | sed 's/[[:space:]]*#.*$//'; }
cat <<MSG
.env created with random secrets (readable by you only), and watch.yaml from watch.docker.yaml.

Start OpenCTI:   docker compose up -d
Then open        http://localhost:$(get OPENCTI_PORT)
and sign in as   $(get OPENCTI_ADMIN_EMAIL)
The password is OPENCTI_ADMIN_PASSWORD in deploy/.env.
MSG
