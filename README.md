# P4 — Bóveda Digital Abierta (Vault) y Gestión de Claves

Proyecto oficial de **Sistemas Operativos** para **Ubuntu Server 26.04** construido con **Node.js 24** utilizando exclusivamente módulos nativos (`node:http`, `node:crypto`, `node:fs`, `node:path`), sin dependencias `npm` externas.

El microservicio actúa como una bóveda criptográfica centralizada para el ecosistema multi-grupo, aislando secretos en memoria RAM volátil (`tmpfs`), cifrando datos sensibles con **AES-256-GCM + AAD**, registrando cada operación en un log de auditoría inmutable (`chattr +a`) y ejecutándose como demonio nativo bajo `systemd` con cuotas de recursos (`cgroups`).

---

## Arquitectura del Sistema

```text
+-----------------------------------+        +-----------------------------------+
|  G1 - Fluye (Control Financiero)  |        | G12 - LexFlow (Expedientes Jud.)  |
|  Puerto: 3001                     |        | Puerto: 3012                      |
|  Cliente: src/vault-client.mjs    |        | Cliente: src/vault-client.mjs     |
+-----------------+-----------------+        +-----------------+-----------------+
                  |                                            |
                  |  HTTP REST/JSON (X-Group-Id + X-Vault-Token)
                  +---------------------+----------------------+
                                        |
                                        v
                +-----------------------------------------------+
                |   P4 - Bóveda Digital Abierta (boveda-p4)     |
                |   Daemon systemd | Node.js 24 | Puerto: 8200  |
                |   cgroups: CPUQuota=50%, MemoryMax=256M       |
                |   Resiliencia: Restart=always, RestartSec=2   |
                +-------+-------------------------------+-------+
                        |                               |
          Lectura/Rotación RAM                 Escritura Append-Only
                        v                               v
        +-------------------------------+   +-----------------------------------+
        | /mnt/boveda_ram (tmpfs 32M)   |   | /var/log/boveda-p4/audit.log      |
        | - secrets.json (chmod 600)    |   | - Formato JSONL                   |
        | - g1.token     (chmod 640)    |   | - Inmutable: chattr +a            |
        | Llaves AES-256 solo en RAM    |   | - Bloquea rm/truncate en kernel   |
        +-------------------------------+   +-----------------------------------+
```

### Mapa de Puertos

| Servicio | Grupo / Proyecto | Puerto TCP | Descripción |
| :--- | :--- | :---: | :--- |
| **Bóveda Digital (Vault)** | **P4** | `8200` | Microservicio criptográfico centralizado (`0.0.0.0:8200`) |
| **Fluye** (Control Financiero) | **G1** | `3001` | Aplicación cliente con llave AES-256 y token propios |
| **LexFlow** (Expedientes Judiciales) | **G12** | `3012` | Aplicación cliente con llave AES-256 y token propios |
| **SSH** (Administración) | Sistema | `22` | Acceso remoto seguro habilitado en `ufw` |

---

## Estructura del Proyecto

```text
p4-boveda-digital/
├── src/
│   ├── server.mjs           # Microservicio/Daemon HTTP en puerto 8200 (solo módulos nativos)
│   └── vault-client.mjs     # Cliente ESM ligero reutilizable para G1 y G12
├── systemd/
│   └── boveda-p4.service    # Unidad nativa de systemd con cgroups y auto-recuperación
├── scripts/
│   ├── setup.sh             # Despliegue automatizado en Ubuntu Server
│   └── test_evaluacion.sh   # Pruebas funcionales, kernel, benchmark y resiliencia
├── docs/.gitkeep
├── slides/.gitkeep
└── README.md
```

---

## Mecanismos de Seguridad y Kernel

1. **Volatilidad de Claves (`tmpfs`)**: Las llaves maestras AES-256 (32 bytes en hexadecimal) y los tokens de grupo se almacenan únicamente en `/mnt/boveda_ram/secrets.json` montado en RAM (`tmpfs`, 32M, `chmod 600`). Nunca tocan el disco persistente.
2. **Aislamiento Criptográfico Multi-Grupo (`AES-256-GCM` + `AAD`)**: Cada operación de cifrado incorpora el `groupId` (`G1` o `G12`) como *Additional Authenticated Data (AAD)*. Si `G1` intenta descifrar un token perteneciente a `G12` (o viceversa), la verificación criptográfica falla y el servidor responde **HTTP 403**. Si el token falta o es inválido, responde **HTTP 401**.
3. **Auditoría Inmutable (`chattr +a`)**: Toda operación (`encrypt`, `decrypt`, `rotate`, `unauthorized`, `forbidden`) se registra con `fs.appendFileSync` en `/var/log/boveda-p4/audit.log` en formato JSONL (`timestamp`, `group`, `action`, `field`, `status`, `sha256`, `latencyMs`). El atributo `+a` del kernel impide borrar o truncar el archivo incluso siendo `root`.
4. **Control de Recursos y Resiliencia (`systemd` + `cgroups`)**: La unidad `boveda-p4.service` aplica `CPUQuota=50%`, `MemoryMax=256M`, `UMask=0077`, `Restart=always` y `RestartSec=2` para recuperarse automáticamente en ~2 segundos ante un fallo fatal (`kill -9`).
5. **Firewall (`ufw`)**: Permite únicamente los puertos `22/tcp`, `3001/tcp`, `3012/tcp` y `8200/tcp`.

---

## Endpoints REST / JSON

| Método | Ruta | Autenticación | Descripción |
| :--- | :--- | :---: | :--- |
| `GET` | `/health` | Pública | Estado del servicio, `pid`, `uptimeSec`, `rssMB`, `tmpfsActive` y `keyVersions`. |
| `POST` | `/api/encrypt` | `X-Group-Id`, `X-Vault-Token` | Cifra `{ field, plaintext }` y devuelve `token` (`vault:v1:<group>:<keyVer>:<iv>:<tag>:<ct>`), `ciphertext`, `iv`, `authTag`, `sha256`, `group`, `keyVersion` y `latencyMs`. |
| `POST` | `/api/decrypt` | `X-Group-Id`, `X-Vault-Token` | Descifra `{ token }` o `{ ciphertext, iv, authTag, keyVersion }` validando el AAD del grupo. Devuelve `{ plaintext, verified: true, group, latencyMs }`. |
| `POST` | `/api/rotate` | `X-Group-Id`, `X-Vault-Token` | Genera una nueva versión de llave AES-256 en `/mnt/boveda_ram/secrets.json` conservando versiones anteriores para descifrado histórico. |
| `GET` | `/api/audit` | `X-Group-Id`, `X-Vault-Token` | Devuelve las últimas 20 entradas del log de auditoría JSONL. |

---

## Integración con `src/vault-client.mjs` (G1 y G12)

Ejemplo de uso desde **G1 (Fluye)**:

```js
import { VaultClient } from './src/vault-client.mjs';

const vault = new VaultClient({
  baseUrl: 'http://127.0.0.1:8200',
  groupId: 'G1',
  tokenFile: '/mnt/boveda_ram/g1.token',
});

const enc = await vault.encrypt('concepto', 'Pago factura #4021');
const dec = await vault.decrypt(enc.token, 'concepto');
console.log(dec.plaintext); // "Pago factura #4021"
```

---

## Instalación en Ubuntu Server 26.04

Requisitos previos: **Ubuntu Server 26.04**, **Node.js 24** (instalado por paquete del sistema o `nvm`), `curl` y `ufw`.

```bash
git clone <URL_DEL_REPOSITORIO> p4-boveda-digital
cd p4-boveda-digital
sudo bash scripts/setup.sh
```

El script `setup.sh` realiza automáticamente:
- Detección del binario real de Node.js 24 (incluyendo `nvm`) y enlace en `/usr/bin/node`.
- Copia de `src/` en `/opt/boveda-p4` con permisos POSIX estrictos (`700` / `600`).
- Montaje de `tmpfs` (32M) en `/mnt/boveda_ram` y generación de llaves/tokens para `G1` y `G12` (`secrets.json` `600` y `g1.token` `640`).
- Creación de `/var/log/boveda-p4/audit.log` con atributo inmutable `chattr +a`.
- Configuración de reglas `ufw` (`22`, `3001`, `3012`, `8200`).
- Instalación, activación e inicio de `boveda-p4.service`.

---

## Pruebas, Métricas y Evaluación

Ejecutar la suite completa de evaluación de la rúbrica:

```bash
sudo bash scripts/test_evaluacion.sh
```

El script imprime los resultados en pantalla y genera el reporte completo en `resultados_metricas.txt`, incluyendo:
1. Estado de `systemd` y parámetros de `cgroups` (`MemoryCurrent`, `CPUQuotaPerSecUSec`, `MemoryMax`, `MainPID`).
2. Verificación de `tmpfs`, permisos POSIX, `lsattr` + prueba de borrado denegado en `audit.log` y estado de `ufw`.
3. Pruebas `curl` de cifrado/descifrado para `G1` y `G12`, aislamiento cruzado (`HTTP 403`), acceso no autorizado (`HTTP 401`) y rotación de clave (`POST /api/rotate`) con compatibilidad histórica.
4. Benchmark de 20 cifrados + 20 descifrados (latencia promedio en ms) y consumo real de RAM (`VmRSS`) y CPU (`ps`).
5. Prueba de resiliencia con `kill -9 <PID>` midiendo el tiempo exacto de recuperación en segundos.
6. Últimas 10 líneas del log de auditoría inmutable.

---

## Comandos Útiles de Verificación Manual

```bash
# Estado del servicio y logs de systemd
sudo systemctl status boveda-p4 --no-pager
sudo journalctl -u boveda-p4 -n 30 --no-pager

# Verificar salud del microservicio
curl -s http://127.0.0.1:8200/health

# Verificar montaje en RAM y atributos del log
df -h /mnt/boveda_ram
ls -la /mnt/boveda_ram
lsattr /var/log/boveda-p4/audit.log

# Ver últimas entradas de auditoría
sudo tail -n 10 /var/log/boveda-p4/audit.log
```
