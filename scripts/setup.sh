#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# P4 - Boveda Digital Abierta (Vault) y Gestion de Claves
# Script de despliegue automatizado para Ubuntu Server 26.04 + Node.js 24
# Uso: sudo bash scripts/setup.sh
# ==============================================================================

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Este script debe ejecutarse como root (sudo bash scripts/setup.sh)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTALL_DIR="/opt/boveda-p4"
RAM_DIR="/mnt/boveda_ram"
SECRETS_FILE="${RAM_DIR}/secrets.json"
G1_TOKEN_FILE="${RAM_DIR}/g1.token"
AUDIT_DIR="/var/log/boveda-p4"
AUDIT_LOG="${AUDIT_DIR}/audit.log"
SERVICE_DEST="/etc/systemd/system/boveda-p4.service"

echo "=================================================================="
echo "  Despliegue P4 - Boveda Digital Abierta (Vault)"
echo "=================================================================="

# ------------------------------------------------------------------------------
# 1. Deteccion de Node.js 24 (incluyendo instalaciones con nvm) y /usr/bin/node
# ------------------------------------------------------------------------------
echo "[1/7] Detectando binario real de Node.js..."

find_node_bin() {
  local candidates=()

  # Priorizar Node 24 en nvm del usuario sudo o root
  if [[ -n "${SUDO_USER:-}" ]]; then
    local user_home
    user_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6 || true)"
    if [[ -n "${user_home}" && -d "${user_home}/.nvm/versions/node" ]]; then
      while IFS= read -r p; do
        candidates+=("$p")
      done < <(ls -d "${user_home}"/.nvm/versions/node/v24*/bin/node 2>/dev/null | sort -V -r || true)
      while IFS= read -r p; do
        candidates+=("$p")
      done < <(ls -d "${user_home}"/.nvm/versions/node/*/bin/node 2>/dev/null | sort -V -r || true)
    fi
  fi

  if [[ -d "/root/.nvm/versions/node" ]]; then
    while IFS= read -r p; do
      candidates+=("$p")
    done < <(ls -d /root/.nvm/versions/node/v24*/bin/node 2>/dev/null | sort -V -r || true)
    while IFS= read -r p; do
      candidates+=("$p")
    done < <(ls -d /root/.nvm/versions/node/*/bin/node 2>/dev/null | sort -V -r || true)
  fi

  # Rutas estandar del sistema
  for sys_bin in /usr/local/bin/node /usr/bin/node; do
    if [[ -x "${sys_bin}" ]]; then
      candidates+=("${sys_bin}")
    fi
  done

  if command -v node >/dev/null 2>&1; then
    candidates+=("$(command -v node)")
  fi

  for bin in "${candidates[@]}"; do
    if [[ -x "${bin}" ]]; then
      readlink -f "${bin}"
      return 0
    fi
  done

  return 1
}

NODE_BIN="$(find_node_bin || true)"
if [[ -z "${NODE_BIN}" || ! -x "${NODE_BIN}" ]]; then
  echo "[ERROR] No se encontro ningun binario de Node.js. Instala Node.js 24 primero." >&2
  exit 1
fi

NODE_VER="$("${NODE_BIN}" -v)"
echo "      Node detectado: ${NODE_BIN} (${NODE_VER})"

if [[ "$(readlink -f /usr/bin/node 2>/dev/null || true)" != "${NODE_BIN}" ]]; then
  echo "      Creando enlace simbolico /usr/bin/node -> ${NODE_BIN} (evita systemd 203/EXEC)..."
  ln -sf "${NODE_BIN}" /usr/bin/node
fi

# ------------------------------------------------------------------------------
# 2. Copiar /src a /opt/boveda-p4 con permisos POSIX seguros
# ------------------------------------------------------------------------------
echo "[2/7] Instalando codigo fuente en ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/src"
cp -f "${REPO_DIR}/src/server.mjs" "${INSTALL_DIR}/src/server.mjs"
cp -f "${REPO_DIR}/src/vault-client.mjs" "${INSTALL_DIR}/src/vault-client.mjs"
if [[ -f "${REPO_DIR}/README.md" ]]; then
  cp -f "${REPO_DIR}/README.md" "${INSTALL_DIR}/README.md"
  chmod 600 "${INSTALL_DIR}/README.md"
fi

chown -R root:root "${INSTALL_DIR}"
chmod 700 "${INSTALL_DIR}"
chmod 700 "${INSTALL_DIR}/src"
chmod 600 "${INSTALL_DIR}/src/server.mjs"
chmod 600 "${INSTALL_DIR}/src/vault-client.mjs"
chmod 755 "${REPO_DIR}/scripts/setup.sh" "${REPO_DIR}/scripts/test_evaluacion.sh"

# ------------------------------------------------------------------------------
# 3. Crear y montar volumen tmpfs de 32M en /mnt/boveda_ram + secretos en RAM
# ------------------------------------------------------------------------------
echo "[3/7] Configurando almacenamiento volatil tmpfs en ${RAM_DIR}..."
mkdir -p "${RAM_DIR}"

if ! mountpoint -q "${RAM_DIR}"; then
  mount -t tmpfs -o size=32M,mode=0755 tmpfs "${RAM_DIR}"
  echo "      tmpfs (32M) montado en ${RAM_DIR}."
else
  echo "      tmpfs ya se encuentra montado en ${RAM_DIR}."
fi

chmod 755 "${RAM_DIR}"

if [[ ! -f "${SECRETS_FILE}" ]]; then
  echo "      Generando llaves maestras AES-256 (32 bytes) y tokens para G1 y G12 en RAM..."
  /usr/bin/node -e '
    const crypto = require("node:crypto");
    const fs = require("node:fs");
    const secrets = {
      G1: {
        name: "Fluye - Control Financiero",
        port: 3001,
        token: "g1_" + crypto.randomBytes(24).toString("hex"),
        currentVersion: 1,
        keys: {
          "1": crypto.randomBytes(32).toString("hex")
        }
      },
      G12: {
        name: "LexFlow - Expedientes Judiciales",
        port: 3012,
        token: "g12_" + crypto.randomBytes(24).toString("hex"),
        currentVersion: 1,
        keys: {
          "1": crypto.randomBytes(32).toString("hex")
        }
      }
    };
    fs.writeFileSync(process.argv[1], JSON.stringify(secrets, null, 2) + "\n", { mode: 0o600 });
  ' "${SECRETS_FILE}"
else
  echo "      Archivo ${SECRETS_FILE} ya existe en RAM; se conservan las claves actuales."
fi

chown root:root "${SECRETS_FILE}"
chmod 600 "${SECRETS_FILE}"

# Exportar token de G1 para lectura local segura por Fluye (grupo p4admin o SUDO_USER)
G1_TOKEN="$(/usr/bin/node -e 'const s = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")); console.log(s.G1.token);' "${SECRETS_FILE}")"
G12_TOKEN="$(/usr/bin/node -e 'const s = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")); console.log(s.G12.token);' "${SECRETS_FILE}")"

TOKEN_GROUP="root"
if getent group p4admin >/dev/null 2>&1; then
  TOKEN_GROUP="p4admin"
elif [[ -n "${SUDO_USER:-}" ]]; then
  TOKEN_GROUP="$(id -gn "${SUDO_USER}")"
fi

printf '%s\n' "${G1_TOKEN}" > "${G1_TOKEN_FILE}"
chown "root:${TOKEN_GROUP}" "${G1_TOKEN_FILE}"
chmod 640 "${G1_TOKEN_FILE}"
echo "      Token G1 guardado en ${G1_TOKEN_FILE} (root:${TOKEN_GROUP}, 640)."

# ------------------------------------------------------------------------------
# 4. Crear log de auditoria append-only e inmutable (chattr +a)
# ------------------------------------------------------------------------------
echo "[4/7] Configurando log de auditoria inmutable (${AUDIT_LOG})..."
mkdir -p "${AUDIT_DIR}"
chown root:root "${AUDIT_DIR}"
chmod 750 "${AUDIT_DIR}"

if [[ ! -f "${AUDIT_LOG}" ]]; then
  touch "${AUDIT_LOG}"
  chown root:root "${AUDIT_LOG}"
  chmod 640 "${AUDIT_LOG}"
fi

ATTRS="$(lsattr "${AUDIT_LOG}" 2>/dev/null | awk '{print $1}' || true)"
if [[ "${ATTRS}" != *a* ]]; then
  chattr +a "${AUDIT_LOG}"
  echo "      Atributo append-only (+a) aplicado a ${AUDIT_LOG}."
else
  echo "      ${AUDIT_LOG} ya posee atributo append-only (+a)."
fi

# ------------------------------------------------------------------------------
# 5. Configuracion segura de firewall UFW (sin cortar SSH)
# ------------------------------------------------------------------------------
echo "[5/7] Configurando UFW (22/tcp, 3001/tcp, 3012/tcp, 8200/tcp)..."
if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp >/dev/null
  ufw allow 3001/tcp >/dev/null
  ufw allow 3012/tcp >/dev/null
  ufw allow 8200/tcp >/dev/null
  ufw --force enable >/dev/null
  echo "      UFW habilitado correctamente."
else
  echo "[AVISO] ufw no esta instalado; omitiendo configuracion de firewall."
fi

# ------------------------------------------------------------------------------
# 6. Instalar y activar unidad nativa de systemd
# ------------------------------------------------------------------------------
echo "[6/7] Instalando unidad systemd ${SERVICE_DEST}..."
cp -f "${REPO_DIR}/systemd/boveda-p4.service" "${SERVICE_DEST}"
chmod 644 "${SERVICE_DEST}"
systemctl daemon-reload
systemctl enable --now boveda-p4.service
systemctl restart boveda-p4.service

# Esperar breve inicializacion
sleep 1

# ------------------------------------------------------------------------------
# 7. Resumen de tokens en RAM y estado del servicio
# ------------------------------------------------------------------------------
echo "[7/7] Verificacion final..."
echo ""
echo "=================================================================="
echo "  TOKENS GENERADOS EN RAM (${SECRETS_FILE})"
echo "=================================================================="
echo "  G1  (Fluye - Puerto 3001)   : ${G1_TOKEN}"
echo "  G12 (LexFlow - Puerto 3012) : ${G12_TOKEN}"
echo "  Archivo local G1            : ${G1_TOKEN_FILE} (permisos 640)"
echo "=================================================================="
echo ""
systemctl status boveda-p4.service --no-pager
