#!/usr/bin/env bash
set -euo pipefail

HOST_NAME="com.localvault.host"
PURGE_VAULT=0

if [[ "${1:-}" == "--purge-vault" ]]; then
  PURGE_VAULT=1
fi

for dir in \
  "${HOME}/.config/google-chrome/NativeMessagingHosts" \
  "${HOME}/.config/chromium/NativeMessagingHosts" \
  "${HOME}/snap/chromium/common/chromium/NativeMessagingHosts"; do
  if [[ -f "${dir}/${HOST_NAME}.json" ]]; then
    rm -f "${dir}/${HOST_NAME}.json"
    echo "Removed ${dir}/${HOST_NAME}.json"
  fi
done

if [[ -L "${HOME}/.local/bin/local-vault" ]]; then
  rm -f "${HOME}/.local/bin/local-vault"
  echo "Removed CLI symlink ${HOME}/.local/bin/local-vault"
fi

if [[ "${PURGE_VAULT}" -eq 1 ]]; then
  rm -rf "${HOME}/.local/share/local-vault"
  echo "Purged encrypted vault directory ${HOME}/.local/share/local-vault"
else
  echo "Preserved your encrypted vault at ${HOME}/.local/share/local-vault (pass --purge-vault to delete)."
fi
