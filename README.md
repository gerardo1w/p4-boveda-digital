# P4 — Bóveda Digital Abierta (Vault) y Gestión de Claves

Microservicio nativo de **Sistemas Operativos** para **Ubuntu Server 26.04 LTS** desarrollado en **Node.js 24** utilizando únicamente módulos estándar (`node:http`, `node:crypto`, `node:fs`, `node:path`), sin dependencias `npm` externas.

Actúa como una bóveda criptográfica centralizada para el ecosistema de proyectos de IHC: protege los datos sensibles de **G1 – Fluye (Control Financiero, `:3001`)** y brinda aislamiento criptográfico para **G12 – LexFlow (Expedientes Judiciales, `:3012`)**, operando como demonio `systemd` con claves en RAM (`tmpfs`), cuotas `cgroups v2`, auditoría inmutable (`chattr +a`) y firewall `ufw`.

- **Institución:** Universidad Nacional Micaela Bastidas de Apurímac (UNAMBA) — EPIIS
- **Asignatura / Docente:** Sistemas Operativos — Mag. Betsabe Milagros Ccolqque Ruiz
- **Integrantes (Grupo P4):** Nazario Ortiz Contreras, Jhon Cristian Avalos Monzon, Jose Gerardo Salas Ochoa
- **Repositorios:** [P4 – Bóveda Digital](https://github.com/gerardo1w/p4-boveda-digital) | [G1 – Fluye Integrado](https://github.com/gerardo1w/fluye)

---

## Arquitectura del Sistema

```text
+-----------------------------------+        +-----------------------------------+
|  G1 - Fluye (Control Financiero)  |        | G12 - LexFlow (Expedientes Jud.)  |
|  Puerto: 3001 (Astro 6 + MySQL 8) |        | Puerto: 3012                      |
|  Cliente: src/server/vault.js     |        | Cliente: src/vault-client.mjs     |
+-----------------+-----------------+        +-----------------+-----------------+
                  |                                            |
                  |  HTTP REST/JSON (X-Group-Id + X-Vault-Token)
                  +---------------------+----------------------+
                                        |
                                        v
                +-----------------------------------------------+
                |   P4 - Bóveda Digital Abierta (boveda-p4)     |
                |   Daemon systemd | Node.js 24 | Puerto: 8200  |
                |   cgroups v2: CPUQuota=50%, MemoryMax=256M    |
                |   Resiliencia: Restart=always, RestartSec=2   |
                +-------+-------------------------------+-------+
                        |                               |
          Lectura/Rotación RAM                 Escritura Append-Only
                        v                               v
        +-------------------------------+   +-----------------------------------+
        | /mnt/boveda_ram (tmpfs 32M)   |   | /var/log/boveda-p4/audit.log      |
        | - secrets.json (chmod 600)    |   | - Formato JSONL + firma SHA-256   |
        | - g1.token     (chmod 640)    |   | - Inmutable: chattr +a            |
        | Llaves AES-256 solo en RAM    |   | - Bloquea rm/truncate en kernel   |
        +-------------------------------+   +-----------------------------------+
```

### Mapa de Puertos

| Servicio | Grupo / Proyecto | Puerto TCP | Descripción |
| :--- | :---: | :---: | :--- |
| **Bóveda Digital (Vault)** | **P4** | `8200` | Microservicio criptográfico centralizado (`0.0.0.0:8200`) |
| **Fluye** (Control Financiero) | **G1** | `3001` | Aplicación web integrada con llave AES-256 y token propios |
| **LexFlow** (Expedientes Judiciales) | **G12** | `3012` | Aplicación cliente con llave AES-256 y token propios |
| **SSH** (Administración) | Sistema | `22` | Acceso remoto seguro habilitado en `ufw` |

---

## Estructura del Repositorio

```text
p4-boveda-digital/
├── src/
│   ├── server.mjs                              # Demonio HTTP :8200 (AES-256-GCM, tmpfs, auditoría JSONL)
│   └── vault-client.mjs                        # Cliente ESM reutilizable para G1 y G12
├── systemd/
│   └── boveda-p4.service                       # Unidad nativa de systemd con cgroups y auto-recuperación
├── scripts/
│   ├── setup.sh                                # Despliegue automatizado en Ubuntu Server
│   └── test_evaluacion.sh                      # Pruebas funcionales, kernel, benchmark y kill -9
├── docs/
│   └── Informe_Tecnico_P4_Boveda_Digital.pdf   # Copia digital del Informe Técnico
├── slides/
│   └── Diapositivas_P4_Boveda_Digital.pptx     # Diapositivas de sustentación presencial
└── README.md                                   # Manual de despliegue y uso
```

---

## 1. Requisitos y Comandos para Levantar el Servicio

### 1.1. Preparación en Ubuntu Server 26.04

```bash
sudo apt update && sudo apt install -y git curl ufw
curl -fsSL [https://deb.nodesource.com/setup_24.x](https://deb.nodesource.com/setup_24.x) | sudo bash -
sudo apt install -y nodejs
node -v   # Esperado: v24.x.x
```

### 1.2. Clonación y despliegue automatizado (`setup.sh`)

```bash
cd ~
git clone [https://github.com/gerardo1w/p4-boveda-digital.git](https://github.com/gerardo1w/p4-boveda-digital.git)
cd p4-boveda-digital
sed -i 's/\r$//' scripts/*.sh systemd/*.service
sudo bash scripts/setup.sh
```

El script `setup.sh` ejecuta automáticamente:
1. Detección del binario real de Node.js 24 (incluyendo `nvm`) y enlace en `/usr/bin/node`.
2. Copia de `src/` en `/opt/boveda-p4` con permisos POSIX restrictivos (`700` / `600`).
3. Montaje de `tmpfs` (`32M`) en `/mnt/boveda_ram` y generación de llaves AES-256 y tokens para `G1` y `G12` (`secrets.json` `600` y `g1.token` `640` para `root:p4admin`).
4. Creación de `/var/log/boveda-p4/audit.log` con atributo inmutable `chattr +a`.
5. Configuración y activación de `ufw` (`22`, `3001`, `3012`, `8200/tcp`).
6. Instalación, habilitación (`enable`) e inicio de `boveda-p4.service` en `systemd`.

> **Nota tras reinicio del servidor:** Como `/mnt/boveda_ram` reside únicamente en RAM (`tmpfs`), al apagar o reiniciar la máquina virtual las llaves se borran por seguridad. Al volver a encender Ubuntu Server, ejecute nuevamente `sudo bash ~/p4-boveda-digital/scripts/setup.sh`.

### 1.3. Gestión manual del demonio `systemd`

```bash
sudo systemctl start boveda-p4     # Iniciar servicio
sudo systemctl restart boveda-p4   # Reiniciar servicio
sudo systemctl stop boveda-p4      # Detener servicio
```

---

## 2. Pruebas de Endpoints y Sockets

### Contrato REST / JSON (`http://127.0.0.1:8200`)

| Método | Ruta | Autenticación | Descripción |
| :---: | :--- | :--- | :--- |
| `GET` | `/health` | Pública | Estado del servicio, `pid`, `uptimeSec`, `rssMB`, `tmpfsActive` y `keyVersions`. |
| `POST` | `/api/encrypt` | `X-Group-Id`, `X-Vault-Token` | Cifra `{ field, plaintext }` con AES-256-GCM + AAD y retorna `token` (`vault:v1:<grp>:<ver>:<iv>:<tag>:<ct>`), `sha256` y `latencyMs`. |
| `POST` | `/api/decrypt` | `X-Group-Id`, `X-Vault-Token` | Descifra `{ token }` validando AAD y tag GCM. Devuelve `{ plaintext, verified: true, group, latencyMs }`. |
| `POST` | `/api/rotate` | `X-Group-Id`, `X-Vault-Token` | Genera una nueva versión de llave en RAM conservando versiones previas para descifrado histórico. |
| `GET` | `/api/audit` | `X-Group-Id`, `X-Vault-Token` | Devuelve las últimas 20 entradas registradas en `/var/log/boveda-p4/audit.log`. |

### 2.1. Verificar que el socket TCP `:8200` está escuchando

```bash
ss -tulpn | grep -E '8200|3001'
```

### 2.2. Pruebas manuales de endpoints con `curl`

```bash
# Cargar token local de G1 desde tmpfs
TOKEN_G1=$(cat /mnt/boveda_ram/g1.token)

# 1. Salud del microservicio (GET /health)
curl -s [http://127.0.0.1:8200/health](http://127.0.0.1:8200/health)

# 2. Cifrar dato sensible de G1 (POST /api/encrypt)
curl -s -X POST [http://127.0.0.1:8200/api/encrypt](http://127.0.0.1:8200/api/encrypt) \
  -H "Content-Type: application/json" \
  -H "X-Group-Id: G1" \
  -H "X-Vault-Token: $TOKEN_G1" \
  -d '{"field":"note","plaintext":"Cuenta BCP 191-99887766"}'

# 3. Descifrar dato (reemplace el valor de token por el obtenido en el paso 2)
curl -s -X POST [http://127.0.0.1:8200/api/decrypt](http://127.0.0.1:8200/api/decrypt) \
  -H "Content-Type: application/json" \
  -H "X-Group-Id: G1" \
  -H "X-Vault-Token: $TOKEN_G1" \
  -d '{"token":"vault:v1:G1:1:..."}'

# 4. Rotar llave maestra de G1 en RAM (POST /api/rotate)
curl -s -X POST [http://127.0.0.1:8200/api/rotate](http://127.0.0.1:8200/api/rotate) \
  -H "X-Group-Id: G1" \
  -H "X-Vault-Token: $TOKEN_G1"

# 5. Consultar auditoría (GET /api/audit)
curl -s [http://127.0.0.1:8200/api/audit](http://127.0.0.1:8200/api/audit) \
  -H "X-Group-Id: G1" \
  -H "X-Vault-Token: $TOKEN_G1"

# 6. Prueba de acceso sin credenciales (esperado: HTTP 401 Unauthorized)
curl -i -s -X POST [http://127.0.0.1:8200/api/encrypt](http://127.0.0.1:8200/api/encrypt) \
  -H "Content-Type: application/json" \
  -d '{"field":"test","plaintext":"sin_token"}'
```

### 2.3. Suite automatizada de pruebas, aislamiento, benchmark y `kill -9`

```bash
sudo bash scripts/test_evaluacion.sh
```

Valida automáticamente el estado de `systemd`/`cgroups`, `tmpfs`, `chattr +a`, `ufw`, cifrado/descifrado de `G1` y `G12`, aislamiento cruzado (`HTTP 403`), control de acceso (`HTTP 401`), rotación `v1 -> v2`, benchmark 20+20 con consumo de `/proc/<PID>/status` y recuperación automática tras `kill -9`, guardando el reporte en `resultados_metricas.txt`.

---

## 3. Comandos para Verificar el Estado en Ubuntu Server

```bash
# Estado del demonio systemd y límites cgroups (CPUQuota=50%, MemoryMax=256M)
sudo systemctl status boveda-p4 --no-pager
systemctl show boveda-p4 -p MainPID,MemoryCurrent,MemoryMax,CPUQuotaPerSecUSec
sudo journalctl -u boveda-p4 -n 25 --no-pager

# Montaje en memoria RAM volátil (tmpfs) y permisos POSIX
df -h /mnt/boveda_ram
ls -la /mnt/boveda_ram

# Log inmutable (chattr +a) y prueba de borrado bloqueado por el kernel
lsattr /var/log/boveda-p4/audit.log
sudo rm -f /var/log/boveda-p4/audit.log   # Esperado: Operation not permitted
sudo tail -n 10 /var/log/boveda-p4/audit.log

# Estado del firewall UFW
sudo ufw status
```

---

## 4. Integración con Aplicaciones de IHC (G1 y G12)

### 4.1. G1 – Fluye (Control Financiero, `:3001`)

El cliente `src/server/vault.js` integrado en [gerardo1w/fluye](https://github.com/gerardo1w/fluye) cifra los campos `concept` y `note` en MySQL 8 y `data/respaldo-fluye.json` y los descifra de forma transparente en las vistas web:

```bash
# Compilar y levantar Fluye SSR conectado a la bóveda (:8200)
cd ~/fluye
npm install && npm run build
HOST=0.0.0.0 PORT=3001 FLUYE_VAULT_URL=[http://127.0.0.1:8200](http://127.0.0.1:8200) node --env-file=.env ./dist/server/entry.mjs

# Verificar salud integrada y persistencia cifrada (en otra sesión SSH)
curl -s [http://127.0.0.1:3001/api/health](http://127.0.0.1:3001/api/health)
mysql -u root -p74042894 -e "SELECT id, concept, note FROM fluye.movements ORDER BY created_at DESC LIMIT 3;"
grep -n "vault:v1:" ~/fluye/data/respaldo-fluye.json
```

### 4.2. G12 – LexFlow (Expedientes Judiciales, `:3012`)

Uso del cliente ligero `src/vault-client.mjs` sin dependencias externas:

```js
import { VaultClient } from './src/vault-client.mjs';

const vaultG12 = new VaultClient({
  baseUrl: process.env.LEXFLOW_VAULT_URL || '[http://127.0.0.1:8200](http://127.0.0.1:8200)',
  groupId: 'G12',
  token: process.env.LEXFLOW_VAULT_TOKEN,
});

const enc = await vaultG12.encrypt('expediente', 'Declaracion reservada EXP-2026-0912');
const dec = await vaultG12.decrypt(enc.token, 'expediente');
console.log(dec.plaintext);
```

---

## Resultados Verificados en Producción (`ubuntu-p4`)

| Prueba / Indicador | Resultado Medido |
| :--- | :--- |
| **Recuperación autónoma ante `kill -9`** | **3.289 s** (`PID 6111 -> PID 6575`, llaves conservadas en `tmpfs`) |
| **Costo criptográfico interno (AES-256-GCM)** | **1.78 ms** promedio (`0.61` – `4.98 ms` en `audit.log`) |
| **Benchmark HTTP (20 encrypt + 20 decrypt)** | **103.27 ms** global (`105.88 ms` encrypt / `100.66 ms` decrypt vía `curl`) |
| **Latencia Fluye (`:3001`) ANTES vs. DESPUÉS** | **202.7 ms** (`98.6 ms` estable) -> **53.85 ms** SSR integrado con Bóveda |
| **Consumo bajo `cgroups v2`** | RAM **16.4 MB / 256 MB** (`6.4%`) · `VmRSS` **62.68 MB** · CPU **4.4% / 50%** |
| **Controles del Kernel y Aislamiento** | `HTTP 403` (cruce G1/G12), `HTTP 401` (sin token), `rm` denegado (`chattr +a`) |