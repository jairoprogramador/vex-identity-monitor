// Lógica pura del monitor: compara lo que el emisor publica en Internet con lo
// esperado y con Key Vault. Sin red ni dependencias; devuelve la lista de problemas.
import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

const MIEMBROS_PRIVADOS = ['d', 'p', 'q', 'dp', 'dq', 'qi'];
// Lo único que el emisor publica (mismas reglas que scripts/validar-sitio.mjs de vex-identity-site).
const PARAMETROS = { kty: 'RSA', use: 'sig', alg: 'RS256' };
const MAX_LLAVES = 2; // la activa y, durante una rotación, la anterior

/**
 * Huella JWK (RFC 7638) de una llave RSA. Es la misma función que
 * scripts/lib/jwk.mjs de vex-identity-site; ambas se prueban con el mismo vector.
 */
export const huella = (n, e) =>
  createHash('sha256').update(`{"e":"${e}","kty":"RSA","n":"${n}"}`).digest('base64url');

/** Igual al archivo que publica vex-identity-site. */
export function documentoEsperado(issuer) {
  return {
    issuer,
    jwks_uri: `${issuer}/jwks.json`,
    response_types_supported: ['id_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    claims_supported: ['sub', 'aud', 'exp', 'iat', 'iss', 'jti'],
  };
}

/** Los valores vienen de un sitio que puede estar comprometido: no se copian tal cual a los logs. */
export const etiqueta = (valor) =>
  String(valor).replace(/[^A-Za-z0-9._' -]/g, '?').slice(0, 64);

const esObjeto = (valor) => valor !== null && typeof valor === 'object' && !Array.isArray(valor);

function problemasDeRespuestas(respuestas) {
  const problemas = [];
  for (const { estado, contentType } of respuestas) {
    if (estado !== 200) problemas.push(`http_estado:${etiqueta(estado)}`);
    if (!String(contentType ?? '').toLowerCase().startsWith('application/json')) {
      problemas.push(`content_type:${etiqueta(contentType)}`);
    }
  }
  return problemas;
}

function problemasDelJwks(jwks, versionesKv) {
  if (!esObjeto(jwks) || !Array.isArray(jwks.keys)) return ['jwks_malformado'];
  // Un JWKS con llaves de más ya es una alteración: se avisa sin recorrerlo.
  if (jwks.keys.length > MAX_LLAVES) return [`jwks_demasiadas_llaves:${jwks.keys.length}`];

  const habilitadas = versionesKv
    .filter((version) => version.habilitada)
    .sort((a, b) => new Date(a.creada) - new Date(b.creada));
  const esLaMisma = (llave, version) => llave.n === version.n && llave.e === version.e;
  const problemas = [];

  for (const llave of jwks.keys) {
    if (!esObjeto(llave)) {
      problemas.push('jwks_malformado');
      continue;
    }
    const kid = etiqueta(llave.kid);
    if (MIEMBROS_PRIVADOS.some((miembro) => Object.hasOwn(llave, miembro))) {
      problemas.push(`jwks_miembro_privado:${kid}`);
    }
    // Aunque n y e sean los de Key Vault: otro alg, use o kty cambia cómo se usa la llave.
    if (Object.entries(PARAMETROS).some(([miembro, valor]) => llave[miembro] !== valor)) {
      problemas.push(`jwks_parametros_invalidos:${kid}`);
    }
    if (!habilitadas.some((version) => esLaMisma(llave, version))) {
      problemas.push(`jwks_llave_desconocida:${kid}`);
    } else if (llave.kid !== huella(llave.n, llave.e)) {
      problemas.push(`jwks_kid_no_es_huella:${kid}`);
    }
  }

  const activa = habilitadas.at(-1);
  if (!activa || !jwks.keys.some((llave) => esObjeto(llave) && esLaMisma(llave, activa))) {
    problemas.push('jwks_sin_llave_activa');
  }
  return problemas;
}

function problemasDelCertificado(emisorCert, casPermitidas) {
  const organizaciones = [emisorCert?.O ?? ''].flat();
  return organizaciones.some((organizacion) => casPermitidas.includes(organizacion))
    ? []
    : [`cert_emisor_no_permitido:${etiqueta(organizaciones.join('+'))}`];
}

/**
 * @param {object} observado
 * @param {string} observado.issuer
 * @param {unknown} observado.documento      Documento de descubrimiento ya parseado (null si no era JSON).
 * @param {unknown} observado.jwks           JWKS ya parseado (null si no era JSON).
 * @param {{estado: number, contentType: string}[]} observado.respuestas  Las dos respuestas HTTP.
 * @param {{n: string, e: string, habilitada: boolean, creada: string|Date}[]} observado.versionesKv
 * @param {{O?: string|string[]}} observado.emisorCert  Emisor del certificado TLS del host.
 * @param {string[]} observado.casPermitidas
 * @returns {string[]} Problemas encontrados (vacía = todo bien).
 */
export function comprobar({ issuer, documento, jwks, respuestas, versionesKv, emisorCert, casPermitidas }) {
  return [
    ...problemasDeRespuestas(respuestas),
    ...(isDeepStrictEqual(documento, documentoEsperado(issuer)) ? [] : ['documento_distinto']),
    ...problemasDelJwks(jwks, versionesKv),
    ...problemasDelCertificado(emisorCert, casPermitidas),
  ];
}
