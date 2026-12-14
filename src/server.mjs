import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const PORT = Number.parseInt(process.env.PORT || '8200', 10);
const HOST = '0.0.0.0';
const RAM_DIR = process.env.BOVEDA_RAM_DIR || '/mnt/boveda_ram';
const SECRETS_PATH = path.join(RAM_DIR, 'secrets.json');
const AUDIT_LOG_PATH = process.env.BOVEDA_AUDIT_LOG || '/var/log/boveda-p4/audit.log';
const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

const START_TIME = Date.now();
let secretsStore = {};

/**
 * Carga las llaves maestras AES-256 y tokens desde tmpfs (RAM volatil).
 */
function loadSecretsFromRam() {
  if (!fs.existsSync(SECRETS_PATH)) {
    throw new Error(`No se encontro el archivo de secretos en RAM: ${SECRETS_PATH}`);
  }
  const raw = fs.readFileSync(SECRETS_PATH, 'utf8');
  const parsed = JSON.parse(raw);

  for (const [groupId, cfg] of Object.entries(parsed)) {
    if (!cfg || typeof cfg.token !== 'string' || !cfg.keys || typeof cfg.currentVersion !== 'number') {
      throw new Error(`Configuracion invalida para el grupo ${groupId} en ${SECRETS_PATH}`);
    }
    const activeKeyHex = cfg.keys[String(cfg.currentVersion)];
    if (!activeKeyHex || Buffer.from(activeKeyHex, 'hex').length !== 32) {
      throw new Error(`Llave AES-256 invalida (debe ser 32 bytes en hex) para ${groupId} v${cfg.currentVersion}`);
    }
  }

  secretsStore = parsed;
}

/**
 * Persiste el estado actualizado de claves (rotacion) unicamente en tmpfs (RAM).
 */
function persistSecretsToRam() {
  fs.writeFileSync(SECRETS_PATH, `${JSON.stringify(secretsStore, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });
}

/**
 * Verifica si BOVEDA_RAM_DIR esta montado efectivamente como tmpfs en el kernel Linux.
 */
function isTmpfsActive() {
  try {
    const mounts = fs.readFileSync('/proc/mounts', 'utf8');
    const normalizedDir = path.resolve(RAM_DIR);
    return mounts.split('\n').some((line) => {
      const parts = line.split(' ');
      return parts.length >= 3 && parts[1] === normalizedDir && parts[2] === 'tmpfs';
    });
  } catch {
    return false;
  }
}

/**
 * Comparacion en tiempo constante para evitar ataques de temporizacion.
 */
function safeTokenEquals(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') {
    return false;
  }
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

/**
 * Calcula SHA-256 en hexadecimal.
 */
function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

/**
 * Calcula latencia en milisegundos con 3 decimales.
 */
function elapsedMs(startNs) {
  const diffNs = process.hrtime.bigint() - startNs;
  return Number((Number(diffNs) / 1e6).toFixed(3));
}

/**
 * Registra cada operacion en modo estrictamente append-only (compatible con chattr +a).
 * Jamas sobrescribe ni trunca el archivo de auditoria.
 */
function appendAuditLog({ group, action, field, status, sha256, latencyMs }) {
  const entry = {
    timestamp: new Date().toISOString(),
    group: group || 'unknown',
    action,
    field: field || '-',
    status,
    sha256: sha256 || '-',
    latencyMs,
  };
  try {
    fs.appendFileSync(AUDIT_LOG_PATH, `${JSON.stringify(entry)}\n`, {
      encoding: 'utf8',
      flag: 'a',
    });
  } catch (err) {
    console.error(`[boveda-p4] Error escribiendo auditoria en ${AUDIT_LOG_PATH}:`, err.message);
  }
}

/**
 * Lee las ultimas N lineas del log de auditoria JSONL.
 */
function readLastAuditEntries(limit = 20) {
  if (!fs.existsSync(AUDIT_LOG_PATH)) {
    return [];
  }
  const content = fs.readFileSync(AUDIT_LOG_PATH, 'utf8');
  const lines = content.split('\n').filter((line) => line.trim().length > 0);
  const slice = lines.slice(-limit);
  return slice.map((line) => {
    try {
      return JSON.parse(line);
    } catch {
      return { raw: line };
    }
  });
}

/**
 * Envia una respuesta JSON estandarizada.
 */
function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

/**
 * Lee y parsea el cuerpo JSON de una peticion HTTP.
 */
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;

    req.on('data', (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Payload demasiado grande'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(parsed);
      } catch {
        reject(Object.assign(new Error('JSON invalido en el cuerpo de la peticion'), { statusCode: 400 }));
      }
    });

    req.on('error', (err) => reject(err));
  });
}

/**
 * Autentica la peticion usando los encabezados X-Group-Id y X-Vault-Token.
 */
function authenticateRequest(req, startNs) {
  const groupId = typeof req.headers['x-group-id'] === 'string' ? req.headers['x-group-id'].trim() : '';
  const token = typeof req.headers['x-vault-token'] === 'string' ? req.headers['x-vault-token'].trim() : '';

  const groupCfg = groupId ? secretsStore[groupId] : null;
  if (!groupCfg || !safeTokenEquals(token, groupCfg.token)) {
    appendAuditLog({
      group: groupId || 'anonymous',
      action: 'unauthorized',
      field: req.url,
      status: 401,
      sha256: '-',
      latencyMs: elapsedMs(startNs),
    });
    return null;
  }

  return { groupId, groupCfg };
}

/**
 * Cifra texto plano usando AES-256-GCM con groupId como AAD.
 */
function encryptForGroup(groupId, groupCfg, plaintext) {
  const keyVersion = groupCfg.currentVersion;
  const keyHex = groupCfg.keys[String(keyVersion)];
  const key = Buffer.from(keyHex, 'hex');
  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(groupId, 'utf8'));

  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const ivHex = iv.toString('hex');
  const tagHex = authTag.toString('hex');
  const ctHex = encrypted.toString('hex');
  const token = `vault:v1:${groupId}:${keyVersion}:${ivHex}:${tagHex}:${ctHex}`;

  return {
    token,
    ciphertext: ctHex,
    iv: ivHex,
    authTag: tagHex,
    keyVersion,
  };
}

/**
 * Parsea un token vault:v1:<group>:<keyVer>:<iv>:<tag>:<ct>.
 */
function parseVaultToken(tokenStr) {
  if (typeof tokenStr !== 'string') {
    return null;
  }
  const parts = tokenStr.split(':');
  if (parts.length !== 7 || parts[0] !== 'vault' || parts[1] !== 'v1') {
    return null;
  }
  const keyVersion = Number.parseInt(parts[3], 10);
  if (!Number.isInteger(keyVersion) || keyVersion < 1) {
    return null;
  }
  return {
    tokenGroup: parts[2],
    keyVersion,
    iv: parts[4],
    authTag: parts[5],
    ciphertext: parts[6],
  };
}

/**
 * Descifra usando AES-256-GCM verificando AAD = groupId autenticado.
 * Si otro grupo intenta descifrar el ciphertext, falla criptograficamente.
 */
function decryptForGroup(groupId, groupCfg, { ciphertext, iv, authTag, keyVersion }) {
  const ver = keyVersion !== undefined ? Number(keyVersion) : groupCfg.currentVersion;
  const keyHex = groupCfg.keys[String(ver)];
  if (!keyHex) {
    throw Object.assign(new Error(`Version de clave no encontrada: v${ver}`), { code: 'KEY_NOT_FOUND' });
  }

  const key = Buffer.from(keyHex, 'hex');
  const ivBuf = Buffer.from(iv, 'hex');
  const tagBuf = Buffer.from(authTag, 'hex');
  const ctBuf = Buffer.from(ciphertext, 'hex');

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, ivBuf);
  decipher.setAAD(Buffer.from(groupId, 'utf8'));
  decipher.setAuthTag(tagBuf);

  const decrypted = Buffer.concat([decipher.update(ctBuf), decipher.final()]);
  return decrypted.toString('utf8');
}

/**
 * Manejador principal de rutas REST/JSON.
 */
async function handleRequest(req, res) {
  const startNs = process.hrtime.bigint();
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;

  // GET /health (publico para systemd, monitoreo y pruebas de resiliencia)
  if (req.method === 'GET' && pathname === '/health') {
    const keyVersions = {};
    for (const [grp, cfg] of Object.entries(secretsStore)) {
      keyVersions[grp] = cfg.currentVersion;
    }
    const rssMB = Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(2));
    const uptimeSec = Number(((Date.now() - START_TIME) / 1000).toFixed(2));

    return sendJson(res, 200, {
      status: 'ok',
      service: 'boveda-p4',
      pid: process.pid,
      uptimeSec,
      rssMB,
      tmpfsActive: isTmpfsActive(),
      keyVersions,
    });
  }

  // Rutas protegidas bajo /api/*
  if (pathname.startsWith('/api/')) {
    const auth = authenticateRequest(req, startNs);
    if (!auth) {
      return sendJson(res, 401, {
        error: 'Unauthorized',
        message: 'Token o grupo invalido o ausente',
      });
    }

    const { groupId, groupCfg } = auth;

    // POST /api/encrypt
    if (req.method === 'POST' && pathname === '/api/encrypt') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        return sendJson(res, err.statusCode || 400, { error: err.message });
      }

      const field = typeof body.field === 'string' && body.field.trim() ? body.field.trim() : 'default';
      if (typeof body.plaintext !== 'string') {
        return sendJson(res, 400, { error: 'El campo "plaintext" es obligatorio y debe ser texto' });
      }

      const result = encryptForGroup(groupId, groupCfg, body.plaintext);
      const digest = sha256Hex(body.plaintext);
      const latencyMs = elapsedMs(startNs);

      appendAuditLog({
        group: groupId,
        action: 'encrypt',
        field,
        status: 200,
        sha256: digest,
        latencyMs,
      });

      return sendJson(res, 200, {
        token: result.token,
        ciphertext: result.ciphertext,
        iv: result.iv,
        authTag: result.authTag,
        sha256: digest,
        group: groupId,
        keyVersion: result.keyVersion,
        latencyMs,
      });
    }

    // POST /api/decrypt
    if (req.method === 'POST' && pathname === '/api/decrypt') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        return sendJson(res, err.statusCode || 400, { error: err.message });
      }

      const field = typeof body.field === 'string' && body.field.trim() ? body.field.trim() : 'token';
      let decryptParams;
      let tokenGroup = null;

      if (typeof body.token === 'string') {
        const parsed = parseVaultToken(body.token);
        if (!parsed) {
          return sendJson(res, 400, { error: 'Formato de token invalido (esperado vault:v1:<group>:<keyVer>:<iv>:<tag>:<ct>)' });
        }
        tokenGroup = parsed.tokenGroup;
        decryptParams = parsed;
      } else if (body.ciphertext && body.iv && body.authTag) {
        decryptParams = {
          ciphertext: body.ciphertext,
          iv: body.iv,
          authTag: body.authTag,
          keyVersion: body.keyVersion,
        };
      } else {
        return sendJson(res, 400, { error: 'Debe proporcionar "token" o { ciphertext, iv, authTag, keyVersion }' });
      }

      try {
        // Si el token declara otro grupo, intentar descifrar igualmente con clave y AAD del grupo autenticado
        // o rechazar de forma estricta con HTTP 403.
        if (tokenGroup && tokenGroup !== groupId) {
          try {
            decryptForGroup(groupId, groupCfg, decryptParams);
          } catch {
            // Fallo criptografico esperado por clave/AAD distinto
          }
          const latencyMs = elapsedMs(startNs);
          appendAuditLog({
            group: groupId,
            action: 'forbidden',
            field,
            status: 403,
            sha256: sha256Hex(decryptParams.ciphertext),
            latencyMs,
          });
          return sendJson(res, 403, {
            error: 'Forbidden',
            message: 'Aislamiento criptografico violado: AAD/clave no corresponde al grupo autenticado',
            group: groupId,
          });
        }

        const plaintext = decryptForGroup(groupId, groupCfg, decryptParams);
        const digest = sha256Hex(plaintext);
        const latencyMs = elapsedMs(startNs);

        appendAuditLog({
          group: groupId,
          action: 'decrypt',
          field,
          status: 200,
          sha256: digest,
          latencyMs,
        });

        return sendJson(res, 200, {
          plaintext,
          verified: true,
          group: groupId,
          latencyMs,
        });
      } catch {
        const latencyMs = elapsedMs(startNs);
        appendAuditLog({
          group: groupId,
          action: 'forbidden',
          field,
          status: 403,
          sha256: sha256Hex(decryptParams.ciphertext || ''),
          latencyMs,
        });
        return sendJson(res, 403, {
          error: 'Forbidden',
          message: 'Fallo de autenticacion criptografica AES-256-GCM (AAD, clave o authTag invalido)',
          group: groupId,
        });
      }
    }

    // POST /api/rotate
    if (req.method === 'POST' && pathname === '/api/rotate') {
      const previousVersion = groupCfg.currentVersion;
      const nextVersion = previousVersion + 1;
      const newKeyHex = crypto.randomBytes(32).toString('hex');

      groupCfg.keys[String(nextVersion)] = newKeyHex;
      groupCfg.currentVersion = nextVersion;

      try {
        persistSecretsToRam();
      } catch (err) {
        // Revertir en memoria si falla escritura en tmpfs
        delete groupCfg.keys[String(nextVersion)];
        groupCfg.currentVersion = previousVersion;
        return sendJson(res, 500, { error: `Error persistiendo rotacion en tmpfs: ${err.message}` });
      }

      const latencyMs = elapsedMs(startNs);
      appendAuditLog({
        group: groupId,
        action: 'rotate',
        field: `key:v${nextVersion}`,
        status: 200,
        sha256: sha256Hex(`${groupId}:v${nextVersion}`),
        latencyMs,
      });

      return sendJson(res, 200, {
        status: 'rotated',
        group: groupId,
        previousVersion,
        keyVersion: nextVersion,
        retainedVersions: Object.keys(groupCfg.keys).map(Number).sort((a, b) => a - b),
        latencyMs,
      });
    }

    // GET /api/audit
    if (req.method === 'GET' && pathname === '/api/audit') {
      const entries = readLastAuditEntries(20);
      return sendJson(res, 200, {
        group: groupId,
        count: entries.length,
        entries,
      });
    }
  }

  return sendJson(res, 404, { error: 'Not Found' });
}

// Arranque del microservicio
loadSecretsFromRam();

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch((err) => {
    console.error('[boveda-p4] Error no controlado:', err);
    if (!res.headersSent) {
      sendJson(res, 500, { error: 'Internal Server Error' });
    }
  });
});

server.listen(PORT, HOST, () => {
  console.log(
    `[boveda-p4] Escuchando en http://${HOST}:${PORT} | PID=${process.pid} | RAM=${SECRETS_PATH} | AUDIT=${AUDIT_LOG_PATH}`
  );
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    console.log(`[boveda-p4] Senal ${signal} recibida, cerrando servidor...`);
    server.close(() => process.exit(0));
  });
}
