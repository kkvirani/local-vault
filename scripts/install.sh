#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VAULT_DIR="${HOME}/.local/share/local-vault"
HOST_NAME="com.localvault.host"
HOST_SCRIPT="${REPO_DIR}/native_host/host.py"
CLI_SCRIPT="${REPO_DIR}/cli/local_vault_cli.py"
MANIFEST_PATH="${REPO_DIR}/extension/manifest.json"
KEY_PEM="${VAULT_DIR}/extension_key.pem"
CUSTOM_EXT_ID=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --extension-id)
      CUSTOM_EXT_ID="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--extension-id <32-char-chrome-extension-id>]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

echo "==> Setting up LocalVault (100% offline)..."
mkdir -p "${VAULT_DIR}/backups" "${HOME}/.local/bin"
chmod 700 "${VAULT_DIR}" "${VAULT_DIR}/backups"

chmod +x "${HOST_SCRIPT}" "${CLI_SCRIPT}" "${REPO_DIR}/scripts/generate_icons.py" "${REPO_DIR}/scripts/uninstall.sh"
python3 "${REPO_DIR}/scripts/generate_icons.py"

if [[ -n "${CUSTOM_EXT_ID}" ]]; then
  EXT_ID="${CUSTOM_EXT_ID}"
  echo "==> Using custom Chrome Extension ID: ${EXT_ID}"
else
  if [[ ! -f "${KEY_PEM}" ]]; then
    echo "==> Generating local offline RSA keypair for deterministic Chrome Extension ID..."
    openssl genrsa 2048 2>/dev/null > "${KEY_PEM}"
    chmod 600 "${KEY_PEM}"
  fi

  PUB_DER_B64="$(openssl rsa -in "${KEY_PEM}" -pubout -outform DER 2>/dev/null | base64 -w 0)"
  EXT_ID="$(python3 - "${PUB_DER_B64}" "${MANIFEST_PATH}" <<'PY'
import base64, hashlib, json, sys
from pathlib import Path

pub_b64 = sys.argv[1]
manifest_path = Path(sys.argv[2])
der = base64.b64decode(pub_b64)
digest = hashlib.sha256(der).digest()[:16]
ext_id = "".join(chr(ord("a") + (b >> 4)) + chr(ord("a") + (b & 0x0F)) for b in digest)

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
manifest["key"] = pub_b64
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(ext_id)
PY
)"
  echo "==> Embedded local public key in extension/manifest.json"
  echo "==> Deterministic Chrome Extension ID: ${EXT_ID}"
fi

write_nm_manifest() {
  local target_dir="$1"
  mkdir -p "${target_dir}"
  local dest="${target_dir}/${HOST_NAME}.json"
  python3 - "${dest}" "${HOST_NAME}" "${HOST_SCRIPT}" "${EXT_ID}" <<'PY'
import json, sys
from pathlib import Path

dest, name, host_path, ext_id = sys.argv[1:5]
data = {
    "name": name,
    "description": "LocalVault 100% Offline Password Manager Native Host",
    "path": host_path,
    "type": "stdio",
    "allowed_origins": [f"chrome-extension://{ext_id}/"],
}
Path(dest).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY
  chmod 600 "${dest}"
  echo "==> Registered Native Messaging host: ${dest}"
}

write_nm_manifest "${HOME}/.config/google-chrome/NativeMessagingHosts"

if [[ -d "${HOME}/snap/chromium/common/chromium" ]]; then
  write_nm_manifest "${HOME}/snap/chromium/common/chromium/NativeMessagingHosts"
fi
if [[ -d "${HOME}/.config/chromium" ]]; then
  write_nm_manifest "${HOME}/.config/chromium/NativeMessagingHosts"
fi

ln -sf "${CLI_SCRIPT}" "${HOME}/.local/bin/local-vault"
echo "==> Linked CLI: ${HOME}/.local/bin/local-vault"

cat <<EOF

LocalVault installation complete!

Next steps to load the Chrome extension:
  1. Open Google Chrome and navigate to: chrome://extensions
  2. Enable "Developer mode" (top-right toggle).
  3. Click "Load unpacked" and select:
       ${REPO_DIR}/extension
  4. Pin LocalVault to your toolbar and click it to create your master password!

Optional CLI usage (make sure ~/.local/bin is in PATH):
  local-vault --help
EOF
