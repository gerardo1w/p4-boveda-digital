import http from 'node:http';
import fs from 'node:fs';

/**
 * Cliente ESM ligero y sin dependencias externas para integrar G1 (Fluye) y G12 (LexFlow)
 * con el microservicio P4 - Boveda Digital Abierta.
 */
export class VaultClient {
  /**
   * @param {object} options
   * @param {string} [options.baseUrl='http://127.0.0.1:8200'] URL base de la boveda P4
   * @param {string} options.groupId Identificador del grupo ('G1' o 'G12')
   * @param {string} [options.token] Token de autenticacion X-Vault-Token
   * @param {string} [options.tokenFile] Ruta local en tmpfs para leer el token (ej. /mnt/boveda_ram/g1.token)
   * @param {number} [options.timeoutMs=5000] Timeout de peticion en milisegundos
   */
  constructor({ baseUrl = 'http://127.0.0.1:8200', groupId, token, tokenFile, timeoutMs = 5000 } = {}) {
    if (!groupId) {
      throw new Error('VaultClient requiere "groupId" (ej. "G1" o "G12")');
    }
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.groupId = groupId;
    this.tokenFile = tokenFile || null;
    this.token = token || (this.tokenFile ? fs.readFileSync(this.tokenFile, 'utf8').trim() : '');
    this.timeoutMs = timeoutMs;
  }

  /**
   * Realiza una peticion HTTP JSON usando unicamente node:http.
   */
  _request(method, endpoint, body = null, includeAuth = true) {
    return new Promise((resolve, reject) => {
      const target = new URL(endpoint, `${this.baseUrl}/`);
      const payload = body !== null ? JSON.stringify(body) : null;

      const headers = {
        Accept: 'application/json',
      };

      if (includeAuth) {
        headers['X-Group-Id'] = this.groupId;
        headers['X-Vault-Token'] = this.token;
      }

      if (payload !== null) {
        headers['Content-Type'] = 'application/json; charset=utf-8';
        headers['Content-Length'] = Buffer.byteLength(payload);
      }

      const req = http.request(
        {
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port || 80,
          path: `${target.pathname}${target.search}`,
          method,
          headers,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (chunk) => chunks.push(chunk));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            let data;
            try {
              data = raw ? JSON.parse(raw) : {};
            } catch {
              data = { raw };
            }

            if (res.statusCode >= 200 && res.statusCode < 300) {
              resolve(data);
            } else {
              const err = new Error(
                data?.message || data?.error || `Error HTTP ${res.statusCode} en ${method} ${endpoint}`
              );
              err.statusCode = res.statusCode;
              err.response = data;
              reject(err);
            }
          });
        }
      );

      req.on('timeout', () => {
        req.destroy(new Error(`Timeout (${this.timeoutMs}ms) conectando con P4 en ${this.baseUrl}`));
      });

      req.on('error', (err) => reject(err));

      if (payload !== null) {
        req.write(payload);
      }
      req.end();
    });
  }

  /**
   * Consulta el estado de salud del microservicio P4.
   */
  health() {
    return this._request('GET', '/health', null, false);
  }

  /**
   * Cifra un campo de texto plano bajo la llave AES-256-GCM y AAD del grupo.
   * @param {string} field Nombre logico del campo (ej. 'concepto', 'expediente')
   * @param {string} plaintext Texto plano a cifrar
   */
  encrypt(field, plaintext) {
    return this._request('POST', '/api/encrypt', { field, plaintext });
  }

  /**
   * Descifra un token vault:v1:... o un objeto { ciphertext, iv, authTag, keyVersion }.
   * @param {string|object} tokenOrPayload
   * @param {string} [field] Nombre logico opcional para auditoria
   */
  decrypt(tokenOrPayload, field) {
    const body = typeof tokenOrPayload === 'string'
      ? { token: tokenOrPayload }
      : { ...tokenOrPayload };
    if (field) {
      body.field = field;
    }
    return this._request('POST', '/api/decrypt', body);
  }

  /**
   * Rota la llave maestra del grupo conservando versiones previas en RAM.
   */
  rotate() {
    return this._request('POST', '/api/rotate', {});
  }

  /**
   * Obtiene las ultimas 20 entradas del log de auditoria append-only.
   */
  getAudit() {
    return this._request('GET', '/api/audit');
  }
}

/**
 * Fabrica auxiliar para instanciar rapidamente el cliente de boveda.
 */
export function createVaultClient(options) {
  return new VaultClient(options);
}

export default VaultClient;
