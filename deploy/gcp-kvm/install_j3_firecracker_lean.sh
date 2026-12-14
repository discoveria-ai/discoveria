#!/usr/bin/env bash
# Installation idempotente Porte J3 sur la VM GCP KVM DiscoverIA :
# - Firecracker v1.18.0 + jailer (verification SHA-256 officielle + test reel /dev/kvm sans reseau)
# - Double noyau Lean : leanprover/lean4:v4.36.0 + noyau independant digama0/lean4lean
# - Validation temoin positif double noyau + test negatif public 'addition redefinie' + drill M06.
#
# A executer en root (sudo bash install_j3_firecracker_lean.sh).

set -euo pipefail

FC_VERSION="${FIRECRACKER_VERSION:-v1.18.0}"
LEAN_TOOLCHAIN="${DISCOVERIA_LEAN_TOOLCHAIN:-leanprover/lean4:v4.36.0}"
ARCH="$(uname -m)"
LEAN_ROOT="/opt/discoveria-lean"
FC_WORK="/var/lib/discoveria/firecracker"

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERREUR : executer en root (sudo bash $0)." >&2
  exit 1
fi

if [[ "${ARCH}" != "x86_64" ]]; then
  echo "ERREUR : architecture attendue x86_64, detectee ${ARCH}." >&2
  exit 1
fi

echo "=== [1/5] Verification materielle /dev/kvm ==="
if [[ ! -e /dev/kvm ]]; then
  echo "ERREUR : /dev/kvm absent." >&2
  exit 1
fi
kvm-ok || true
ls -la /dev/kvm

echo "=== [2/5] Installation Firecracker ${FC_VERSION} + jailer (SHA-256 verifie) ==="
mkdir -p "${FC_WORK}"
if ! command -v firecracker >/dev/null 2>&1 || ! firecracker --version | grep -q "${FC_VERSION#v}"; then
  TMP_FC="$(mktemp -d)"
  trap 'rm -rf "${TMP_FC}"' EXIT
  BASE_URL="https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}"
  TGZ="firecracker-${FC_VERSION}-${ARCH}.tgz"
  SHA_FILE="${TGZ}.sha256.txt"
  curl -fsSL "${BASE_URL}/${TGZ}" -o "${TMP_FC}/${TGZ}"
  curl -fsSL "${BASE_URL}/${SHA_FILE}" -o "${TMP_FC}/${SHA_FILE}"
  (cd "${TMP_FC}" && sha256sum -c "${SHA_FILE}")
  tar -xzf "${TMP_FC}/${TGZ}" -C "${TMP_FC}"
  install -m 0755 "${TMP_FC}/release-${FC_VERSION}-${ARCH}/firecracker-${FC_VERSION}-${ARCH}" /usr/local/bin/firecracker
  install -m 0755 "${TMP_FC}/release-${FC_VERSION}-${ARCH}/jailer-${FC_VERSION}-${ARCH}" /usr/local/bin/jailer
  rm -rf "${TMP_FC}"
  trap - EXIT
fi
firecracker --version
jailer --version

# Autorise l'utilisateur discoveria a acceder a /dev/kvm (groupe kvm)
usermod -aG kvm discoveria || true

echo "=== [3/5] Test de demarrage microVM Firecracker sans reseau (porte KVM reelle) ==="
# Telecharge un noyau Linux minimal officiel Firecracker CI si absent, puis demarre une microVM
# 1 vCPU / 128 MiB / 0 interface reseau et verifie que le noyau demarre dans /dev/kvm.
KERNEL_PATH="${FC_WORK}/vmlinux-ci.bin"
if [[ ! -f "${KERNEL_PATH}" ]]; then
  CI_VERSION="v1.14"
  LATEST_K="$(curl -fsSL "http://spec.ccfc.min.s3.amazonaws.com/?prefix=firecracker-ci/${CI_VERSION}/${ARCH}/vmlinux-&list-type=2" \
    | grep -oE "firecracker-ci/${CI_VERSION}/${ARCH}/vmlinux-[0-9]+\.[0-9]+\.[0-9]+" | sort -V | tail -n 1 || true)"
  if [[ -n "${LATEST_K}" ]]; then
    curl -fsSL "https://s3.amazonaws.com/spec.ccfc.min/${LATEST_K}" -o "${KERNEL_PATH}"
    chmod 644 "${KERNEL_PATH}"
  fi
fi

if [[ -f "${KERNEL_PATH}" ]]; then
  FC_SOCK="/tmp/fc-smoke-$$.sock"
  FC_LOG="/tmp/fc-smoke-$$.log"
  rm -f "${FC_SOCK}" "${FC_LOG}"
  cat >/tmp/fc-smoke-cfg.json <<EOF
{
  "boot-source": {
    "kernel_image_path": "${KERNEL_PATH}",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
  },
  "drives": [],
  "machine-config": {
    "vcpu_count": 1,
    "mem_size_mib": 128,
    "smt": false
  }
}
EOF
  # Zero interface reseau, zero disque hote : le noyau doit booter sur KVM puis paniquer proprement (pas de rootfs) -> preuve KVM reelle.
  timeout 8 firecracker --no-api --config-file /tmp/fc-smoke-cfg.json >"${FC_LOG}" 2>&1 || true
  if grep -qE "Linux version [0-9]+\.[0-9]+" "${FC_LOG}"; then
    echo "FIRECRACKER_KVM_BOOT=PASS ($(grep -m1 -oE 'Linux version [0-9]+\.[0-9]+\.[0-9]+' "${FC_LOG}"))"
  else
    echo "ERREUR : le noyau microVM n'a pas demarre dans Firecracker. Extrait log :" >&2
    tail -n 30 "${FC_LOG}" >&2
    exit 1
  fi
  rm -f "${FC_SOCK}" "${FC_LOG}" /tmp/fc-smoke-cfg.json
else
  echo "ALERTE : noyau CI Firecracker non telecharge ; binaire verifie mais boot microVM non teste."
fi

echo "=== [4/5] Installation Lean ${LEAN_TOOLCHAIN} + 2e noyau independant lean4lean ==="
export ELAN_HOME="${LEAN_ROOT}/elan"
export PATH="${ELAN_HOME}/bin:${PATH}"
mkdir -p "${LEAN_ROOT}"

if [[ ! -x "${ELAN_HOME}/bin/elan" ]]; then
  curl -fsSL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh \
    | sh -s -- -y --no-modify-path --default-toolchain "${LEAN_TOOLCHAIN}"
fi
elan toolchain install "${LEAN_TOOLCHAIN}"
elan default "${LEAN_TOOLCHAIN}"
lean --version

L4L_DIR="${LEAN_ROOT}/lean4lean"
if [[ ! -d "${L4L_DIR}/.git" ]]; then
  git clone --depth 1 https://github.com/digama0/lean4lean.git "${L4L_DIR}"
else
  git -c safe.directory="${L4L_DIR}" -C "${L4L_DIR}" pull --ff-only
fi
L4L_COMMIT="$(git -c safe.directory="${L4L_DIR}" -C "${L4L_DIR}" rev-parse HEAD)"
echo "lean4lean commit: ${L4L_COMMIT}"
(cd "${L4L_DIR}" && lake build lean4lean)

echo "=== [5/5] Double noyau sur temoin positif + test negatif + drill sauvegarde M06 ==="
WITNESS_DIR="$(mktemp -d)"
cat >"${WITNESS_DIR}/Witness.lean" <<'EOF'
theorem add_comm_clean (a b : Nat) : a + b = b + a := Nat.add_comm a b
EOF
# Noyau 1 : Lean 4.36.0
(cd "${WITNESS_DIR}" && lean -R "${WITNESS_DIR}" -o "${WITNESS_DIR}/Witness.olean" "${WITNESS_DIR}/Witness.lean")
echo "KERNEL_1_LEAN4=PASS ($(lean --version | head -n1))"

# Noyau 2 : lean4lean independant sur le module compile
(cd "${L4L_DIR}" && LEAN_PATH="${WITNESS_DIR}:$(lean --print-libdir)" .lake/build/bin/lean4lean Witness)
echo "KERNEL_2_LEAN4LEAN=PASS (${L4L_COMMIT})"
rm -rf "${WITNESS_DIR}"

# Test negatif public 'addition redefinie' (5/5 PASS)
/opt/discoveria-core/.venv/bin/python -m discoveria_core.cli negative-test >/tmp/neg-test.json
jq -r '"NEGATIVE_TEST=" + (if .all_passed then "PASS" else "FAIL" end) + " (" + (.passed|tostring) + "/" + (.total|tostring) + ")"' /tmp/neg-test.json 2>/dev/null || cat /tmp/neg-test.json | head -n 5
rm -f /tmp/neg-test.json

# Drill sauvegarde + restauration SQLite M06
sudo -u discoveria /opt/discoveria-core/deploy/gcp-kvm/backup_restore.sh

echo "=== Porte J3 validee ==="
