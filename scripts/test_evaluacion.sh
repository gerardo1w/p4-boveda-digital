#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# P4 - Boveda Digital Abierta (Vault) y Gestion de Claves
# Script de evaluacion, pruebas de aislamiento, benchmark y resiliencia
# Uso: sudo bash scripts/test_evaluacion.sh
# ==============================================================================

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Este script debe ejecutarse como root (sudo bash scripts/test_evaluacion.sh)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUTPUT_FILE="${REPO_DIR}/resultados_metricas.txt"
BASE_URL="http://127.0.0.1:8200"
SECRETS_FILE="/mnt/boveda_ram/secrets.json"
AUDIT_LOG="/var/log/boveda-p4/audit.log"

# Redirigir toda la salida simultaneamente a pantalla y a resultados_metricas.txt
exec > >(tee "${OUTPUT_FILE}") 2>&1

echo "========================================================================"
echo "  EVALUACION Y METRICAS - P4 BOVEDA DIGITAL ABIERTA (VAULT)"
echo "  Fecha: $(date -Iseconds)"
echo "  Host : $(hostname) | Kernel: $(uname -r) | Node: $(/usr/bin/node -v)"
echo "========================================================================"
echo ""

if [[ ! -f "${SECRETS_FILE}" ]]; then
  echo "[ERROR] No existe ${SECRETS_FILE}. Ejecuta primero: sudo bash scripts/setup.sh"
  exit 1
fi

G1_TOKEN="$(/usr/bin/node -e 'const s = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")); console.log(s.G1.token);' "${SECRETS_FILE}")"
G12_TOKEN="$(/usr/bin/node -e 'const s = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")); console.log(s.G12.token);' "${SECRETS_FILE}")"

# ------------------------------------------------------------------------------
# a) Estado del servicio systemd y limites cgroups
# ------------------------------------------------------------------------------
echo "------------------------------------------------------------------------"
echo " [a] ESTADO DE SYSTEMD Y LIMITES CGROUPS"
echo "------------------------------------------------------------------------"
systemctl status boveda-p4 --no-pager || true
echo ""
systemctl show boveda-p4 -p MemoryCurrent,CPUQuotaPerSecUSec,MemoryMax,MainPID
echo ""

# ------------------------------------------------------------------------------
# b) Mecanismos del Kernel (tmpfs, POSIX, chattr +a, UFW)
# ------------------------------------------------------------------------------
echo "------------------------------------------------------------------------"
echo " [b] MECANISMOS DEL KERNEL (tmpfs, chattr +a, UFW)"
echo "------------------------------------------------------------------------"
echo ">>> df -h /mnt/boveda_ram"
df -h /mnt/boveda_ram
echo ""
echo ">>> mount | grep boveda_ram"
mount | grep boveda_ram
echo ""
echo ">>> ls -la /mnt/boveda_ram"
ls -la /mnt/boveda_ram
echo ""
echo ">>> lsattr ${AUDIT_LOG}"
lsattr "${AUDIT_LOG}"
echo ""
echo ">>> Prueba de inmutabilidad: rm -f ${AUDIT_LOG}"
if rm -f "${AUDIT_LOG}" 2>&1; then
  echo "[FALLO] El archivo pudo borrarse (chattr +a no activo)."
else
  echo "[OK] Borrado bloqueado por el kernel (Operation not permitted)."
fi
echo ""
echo ">>> ufw status"
ufw status || true
echo ""

# ------------------------------------------------------------------------------
# c) Pruebas funcionales y aislamiento criptografico multi-grupo
# ------------------------------------------------------------------------------
echo "------------------------------------------------------------------------"
echo " [c] PRUEBAS FUNCIONALES Y AISLAMIENTO MULTI-GRUPO (curl)"
echo "------------------------------------------------------------------------"

# 1. Cifrar y descifrar movimiento financiero de G1 (Fluye)
echo ">>> 1) G1 (Fluye) - Cifrado y descifrado de movimiento financiero"
G1_PLAIN="Concepto: Pago nomina quincenal | Nota: Cuenta ahorro #4829-01 USD 1250.00"
G1_ENC_RESP="$(curl -sS -X POST "${BASE_URL}/api/encrypt" \
  -H "Content-Type: application/json" \
  -H "X-Group-Id: G1" \
  -H "X-Vault-Token: ${G1_TOKEN}" \
  -d "{\"field\":\"concepto_nota\",\"plaintext\":\"${G1_PLAIN}\"}")"
echo "Encrypt G1: ${G1_ENC_RESP}"

G1_CIPHER_TOKEN="$(/usr/bin/node -e 'console.log(JSON.parse(process.argv[1]).token)' "${G1_ENC_RESP}")"

G1_DEC_RESP="$(curl -sS -X POST "${BASE_URL}/api/decrypt" \
  -H "Content-Type: application/json" \
  -H "X-Group-Id: G1" \
  -H "X-Vault-Token: ${G1_TOKEN}" \
  -d "{\"field\":\"concepto_nota\",\"token\":\"${G1_CIPHER_TOKEN}\"}")"
echo "Decrypt G1: ${G1_DEC_RESP}"

G1_DEC_PLAIN="$(/usr/bin/node -e 'console.log(JSON.parse(process.argv[1]).plaintext)' "${G1_DEC_RESP}")"
if [[ "${G1_DEC_PLAIN}" == "${G1_PLAIN}" ]]; then
  echo "[OK] G1 cifrado/descifrado verificado correctamente."
else
  echo "[FALLO] G1 plaintext no coincide."
  exit 1
fi
echo ""

# 2. Cifrar y descifrar expediente confidencial de G12 (LexFlow)
echo ">>> 2) G12 (LexFlow) - Cifrado y descifrado de expediente judicial"
G12_PLAIN="Expediente #EXP-2026-0912 | Confidencial: Declaracion reservada testigo clave"
G12_ENC_RESP="$(curl -sS -X POST "${BASE_URL}/api/encrypt" \
  -H "Content-Type: application/json" \
  -H "X-Group-Id: G12" \
  -H "X-Vault-Token: ${G12_TOKEN}" \
  -d "{\"field\":\"expediente\",\"plaintext\":\"${G12_PLAIN}\"}")"
echo "Encrypt G12: ${G12_ENC_RESP}"

G12_CIPHER_TOKEN="$(/usr/bin/node -e 'console.log(JSON.parse(process.argv[1]).token)' "${G12_ENC_RESP}")"

G12_DEC_RESP="$(curl -sS -X POST "${BASE_URL}/api/decrypt" \
  -H "Content-Type: application/json" \
  -H "X-Group-Id: G12" \
  -H "X-Vault-Token: ${G12_TOKEN}" \
  -d "{\"field\":\"expediente\",\"token\":\"${G12_CIPHER_TOKEN}\"}")"
echo "Decrypt G12: ${G12_DEC_RESP}"

G12_DEC_PLAIN="$(/usr/bin/node -e 'console.log(JSON.parse(process.argv[1]).plaintext)' "${G12_DEC_RESP}")"
if [[ "${G12_DEC_PLAIN}" == "${G12_PLAIN}" ]]; then
  echo "[OK] G12 cifrado/descifrado verificado correctamente."
else
  echo "[FALLO] G12 plaintext no coincide."
  exit 1
fi
echo ""

# 3. Intento cruzado: G1 intenta descifrar token de G12 -> debe devolver HTTP 403
echo ">>> 3) Aislamiento cruzado: G1 intenta descifrar ciphertext de G12 (esperado HTTP 403)"
CROSS_HTTP_CODE="$(curl -sS -o /tmp/p4_cross_resp.json -w "%{http_code}" -X POST "${BASE_URL}/api/decrypt" \
  -H "Content-Type: application/json" \
  -H "X-Group-Id: G1" \
  -H "X-Vault-Token: ${G1_TOKEN}" \
  -d "{\"field\":\"expediente\",\"token\":\"${G12_CIPHER_TOKEN}\"}")"
echo "HTTP ${CROSS_HTTP_CODE} | Respuesta: $(cat /tmp/p4_cross_resp.json)"
rm -f /tmp/p4_cross_resp.json
if [[ "${CROSS_HTTP_CODE}" == "403" ]]; then
  echo "[OK] Aislamiento criptografico AAD verificado (HTTP 403)."
else
  echo "[FALLO] Se esperaba HTTP 403 y se obtuvo ${CROSS_HTTP_CODE}."
  exit 1
fi
echo ""

# 4. Peticion sin token -> debe devolver HTTP 401
echo ">>> 4) Peticion sin token de autenticacion (esperado HTTP 401)"
UNAUTH_HTTP_CODE="$(curl -sS -o /tmp/p4_unauth_resp.json -w "%{http_code}" -X POST "${BASE_URL}/api/encrypt" \
  -H "Content-Type: application/json" \
  -d '{"field":"test","plaintext":"sin-token"}')"
echo "HTTP ${UNAUTH_HTTP_CODE} | Respuesta: $(cat /tmp/p4_unauth_resp.json)"
rm -f /tmp/p4_unauth_resp.json
if [[ "${UNAUTH_HTTP_CODE}" == "401" ]]; then
  echo "[OK] Control de acceso verificado (HTTP 401)."
else
  echo "[FALLO] Se esperaba HTTP 401 y se obtuvo ${UNAUTH_HTTP_CODE}."
  exit 1
fi
echo ""

# 5. Rotacion de clave de G1 y verificacion de descifrado historico
echo ">>> 5) Rotacion de clave de G1 (POST /api/rotate) y compatibilidad historica"
ROTATE_RESP="$(curl -sS -X POST "${BASE_URL}/api/rotate" \
  -H "Content-Type: application/json" \
  -H "X-Group-Id: G1" \
  -H "X-Vault-Token: ${G1_TOKEN}")"
echo "Rotate G1: ${ROTATE_RESP}"

HIST_DEC_RESP="$(curl -sS -X POST "${BASE_URL}/api/decrypt" \
  -H "Content-Type: application/json" \
  -H "X-Group-Id: G1" \
  -H "X-Vault-Token: ${G1_TOKEN}" \
  -d "{\"field\":\"concepto_nota_historico\",\"token\":\"${G1_CIPHER_TOKEN}\"}")"
echo "Descifrado historico tras rotacion: ${HIST_DEC_RESP}"

HIST_DEC_PLAIN="$(/usr/bin/node -e 'console.log(JSON.parse(process.argv[1]).plaintext)' "${HIST_DEC_RESP}")"
if [[ "${HIST_DEC_PLAIN}" == "${G1_PLAIN}" ]]; then
  echo "[OK] Dato cifrado antes de la rotacion sigue descifrandose correctamente."
else
  echo "[FALLO] No se pudo descifrar el dato historico tras la rotacion."
  exit 1
fi
echo ""

# ------------------------------------------------------------------------------
# d) Benchmark de rendimiento (20 encrypt + 20 decrypt) + RAM/CPU reales
# ------------------------------------------------------------------------------
echo "------------------------------------------------------------------------"
echo " [d] BENCHMARK DE RENDIMIENTO (20 ENCRYPT + 20 DECRYPT) Y RECURSOS"
echo "------------------------------------------------------------------------"

ENC_TOTAL_NS=0
DEC_TOTAL_NS=0
TOKENS_BENCH=()

for i in $(seq 1 20); do
  T0="$(date +%s%N)"
  RESP="$(curl -sS -X POST "${BASE_URL}/api/encrypt" \
    -H "Content-Type: application/json" \
    -H "X-Group-Id: G1" \
    -H "X-Vault-Token: ${G1_TOKEN}" \
    -d "{\"field\":\"bench_${i}\",\"plaintext\":\"Movimiento financiero benchmark #${i} - USD 999.99\"}")"
  T1="$(date +%s%N)"
  ENC_TOTAL_NS=$((ENC_TOTAL_NS + (T1 - T0)))
  TOKENS_BENCH+=("$(/usr/bin/node -e 'console.log(JSON.parse(process.argv[1]).token)' "${RESP}")")
done

for i in $(seq 0 19); do
  TOK="${TOKENS_BENCH[$i]}"
  T0="$(date +%s%N)"
  curl -sS -X POST "${BASE_URL}/api/decrypt" \
    -H "Content-Type: application/json" \
    -H "X-Group-Id: G1" \
    -H "X-Vault-Token: ${G1_TOKEN}" \
    -d "{\"field\":\"bench_dec_${i}\",\"token\":\"${TOK}\"}" >/dev/null
  T1="$(date +%s%N)"
  DEC_TOTAL_NS=$((DEC_TOTAL_NS + (T1 - T0)))
done

ENC_AVG_MS="$(/usr/bin/node -e "console.log((${ENC_TOTAL_NS} / 20 / 1e6).toFixed(3))")"
DEC_AVG_MS="$(/usr/bin/node -e "console.log((${DEC_TOTAL_NS} / 20 / 1e6).toFixed(3))")"
TOTAL_AVG_MS="$(/usr/bin/node -e "console.log(((${ENC_TOTAL_NS} + ${DEC_TOTAL_NS}) / 40 / 1e6).toFixed(3))")"

MAIN_PID="$(systemctl show -p MainPID --value boveda-p4)"
VM_RSS_KB="$(awk '/^VmRSS:/ {print $2}' "/proc/${MAIN_PID}/status" 2>/dev/null || echo 0)"
RSS_MB="$(/usr/bin/node -e "console.log((${VM_RSS_KB} / 1024).toFixed(2))")"

echo "Resultados Benchmark (40 operaciones HTTP + AES-256-GCM + auditoria JSONL):"
echo "  - Latencia promedio ENCRYPT (20 req): ${ENC_AVG_MS} ms"
echo "  - Latencia promedio DECRYPT (20 req): ${DEC_AVG_MS} ms"
echo "  - Latencia promedio GLOBAL  (40 req): ${TOTAL_AVG_MS} ms"
echo ""
echo "Consumo real de recursos (PID=${MAIN_PID}):"
echo "  - /proc/${MAIN_PID}/status VmRSS    : ${VM_RSS_KB} kB (${RSS_MB} MB)"
ps -p "${MAIN_PID}" -o pid,ppid,%cpu,%mem,rss,vsz,etime,comm
echo ""

# ------------------------------------------------------------------------------
# e) Prueba de resiliencia (kill -9 y recuperacion automatica systemd)
# ------------------------------------------------------------------------------
echo "------------------------------------------------------------------------"
echo " [e] PRUEBA DE RESILIENCIA (kill -9 -> recuperacion automatica systemd)"
echo "------------------------------------------------------------------------"

INITIAL_PID="$(systemctl show -p MainPID --value boveda-p4)"
echo "PID inicial capturado: ${INITIAL_PID}"
echo "Ejecutando: kill -9 ${INITIAL_PID}"

START_NS="$(date +%s%N)"
kill -9 "${INITIAL_PID}"

NEW_PID=""
HEALTH_RESP=""
for _ in $(seq 1 100); do
  HEALTH_RESP="$(curl -sS --max-time 1 "${BASE_URL}/health" 2>/dev/null || true)"
  if [[ -n "${HEALTH_RESP}" ]]; then
    CANDIDATE_PID="$(/usr/bin/node -e 'try{console.log(JSON.parse(process.argv[1]).pid || "")}catch{}' "${HEALTH_RESP}")"
    if [[ -n "${CANDIDATE_PID}" && "${CANDIDATE_PID}" != "${INITIAL_PID}" ]]; then
      NEW_PID="${CANDIDATE_PID}"
      break
    fi
  fi
  sleep 0.1
done
END_NS="$(date +%s%N)"

RECOVERY_SEC="$(/usr/bin/node -e "console.log(((${END_NS} - ${START_NS}) / 1e9).toFixed(3))")"
echo "Servicio recuperado con nuevo PID: ${NEW_PID} (PID anterior: ${INITIAL_PID})"
echo "Tiempo exacto de recuperacion    : ${RECOVERY_SEC} segundos"
echo "Respuesta /health                : ${HEALTH_RESP}"
echo ""
systemctl status boveda-p4 --no-pager || true
echo ""

# ------------------------------------------------------------------------------
# f) Ultimas 10 lineas del log de auditoria inmutable
# ------------------------------------------------------------------------------
echo "------------------------------------------------------------------------"
echo " [f] ULTIMAS 10 LINEAS DE ${AUDIT_LOG}"
echo "------------------------------------------------------------------------"
tail -n 10 "${AUDIT_LOG}"
echo ""
echo "========================================================================"
echo "  EVALUACION COMPLETADA. Resultados guardados en: ${OUTPUT_FILE}"
echo "========================================================================"
