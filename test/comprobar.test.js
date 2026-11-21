import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { describe, test } from 'node:test';
import { comprobar, documentoEsperado, etiqueta, huella } from '../src/comprobar.js';

// Mismo vector que test/vector-huella.mjs de vex-identity-site: llave pública fija
// y el kid que calcula openssl para ella.
const VECTOR = {
  n: 'yazK9CJ65tFX8zMvXiCrFp7Eve2KP9h8tqH9yo8FDxoguHMXREhMY5t8iwIzLjhw3b7_-AaWkvvUrzdsNR439s51YWHam9kNj7QCU3mxmka61bxpa_wtKOyxOJ7Y5JpZAtSDmdTOirEithMchDYEWR6MDk0Uzlwby-uPO7KMoqo6DSpzuhLegtXUOP1WZx7bzLTFqsUsfMPAkIfYmj9Oe5z1-O-qHdx_tshQBBNcN1Pk14X0JE3DNSUDFA9ZQVpk53i81QO7T4MA-7-hQ-pIKxE9kLAxcSJ155-lYpD3z9fQatxxuWv4EFSNTBiJkpLVpcN5tFcul8ZtImdzpBykCw',
  e: 'AQAB',
  kid: 'yu5IiuIO3B47zndqQyUpes9bI1R3SCMftihU1K_5omI',
};

const ISSUER = 'https://id-dev.vexja.com';
const JSON_OK = { estado: 200, contentType: 'application/json' };

function llavePublica() {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const { n, e } = publicKey.export({ format: 'jwk' });
  return { n, e };
}
const comoJwk = ({ n, e }) => ({ kty: 'RSA', use: 'sig', alg: 'RS256', kid: huella(n, e), n, e });
const cambiarUnCaracter = (texto) => (texto[0] === 'A' ? 'B' : 'A') + texto.slice(1);

const ANTERIOR = { ...llavePublica(), habilitada: true, creada: '2026-01-01T00:00:00Z' };
const ACTIVA = { ...llavePublica(), habilitada: true, creada: '2026-06-01T00:00:00Z' };
const RETIRADA = { ...llavePublica(), habilitada: false, creada: '2025-01-01T00:00:00Z' };

/** Observación correcta; cada prueba altera solo lo que quiere demostrar. */
const observado = (cambios = {}) => ({
  issuer: ISSUER,
  documento: documentoEsperado(ISSUER),
  jwks: { keys: [comoJwk(ACTIVA)] },
  respuestas: [JSON_OK, JSON_OK],
  versionesKv: [ACTIVA, ANTERIOR, RETIRADA],
  emisorCert: { O: 'Google Trust Services', CN: 'WE1' },
  casPermitidas: ['Google Trust Services', "Let's Encrypt"],
  ...cambios,
});

describe('huella', () => {
  test('coincide con el kid que calcula openssl para la llave fija', () => {
    assert.equal(huella(VECTOR.n, VECTOR.e), VECTOR.kid);
  });
});

describe('comprobar', () => {
  test('todo correcto devuelve una lista vacía', () => {
    assert.deepEqual(comprobar(observado()), []);
  });

  test('acepta la llave anterior junto a la activa (rotación en curso)', () => {
    const jwks = { keys: [comoJwk(ANTERIOR), comoJwk(ACTIVA)] };
    assert.deepEqual(comprobar(observado({ jwks })), []);
  });

  test('acepta Content-Type con charset y una CA con varias organizaciones', () => {
    const respuestas = [{ estado: 200, contentType: 'application/json; charset=utf-8' }, JSON_OK];
    const emisorCert = { O: ['Otra', "Let's Encrypt"] };
    assert.deepEqual(comprobar(observado({ respuestas, emisorCert })), []);
  });

  test('documento con un claims_supported extra', () => {
    const esperado = documentoEsperado(ISSUER);
    const documento = { ...esperado, claims_supported: [...esperado.claims_supported, 'email'] };
    assert.deepEqual(comprobar(observado({ documento })), ['documento_distinto']);
  });

  test('documento con miembro extra, de otro issuer o que no es JSON', () => {
    const conExtra = { ...documentoEsperado(ISSUER), token_endpoint: 'https://otro.example' };
    assert.deepEqual(comprobar(observado({ documento: conExtra })), ['documento_distinto']);
    const deProd = documentoEsperado('https://id.vexja.com');
    assert.deepEqual(comprobar(observado({ documento: deProd })), ['documento_distinto']);
    assert.deepEqual(comprobar(observado({ documento: null })), ['documento_distinto']);
  });

  test('JWKS con una llave que no está en Key Vault', () => {
    const ajena = comoJwk(llavePublica());
    const jwks = { keys: [comoJwk(ACTIVA), ajena] };
    assert.deepEqual(comprobar(observado({ jwks })), [`jwks_llave_desconocida:${ajena.kid}`]);
  });

  test('llave con n alterado en un carácter', () => {
    const alterada = { ...comoJwk(ACTIVA), n: cambiarUnCaracter(ACTIVA.n) };
    assert.deepEqual(comprobar(observado({ jwks: { keys: [alterada] } })), [
      `jwks_llave_desconocida:${alterada.kid}`,
      'jwks_sin_llave_activa',
    ]);
  });

  test('kid falso sobre una llave real', () => {
    const jwks = { keys: [{ ...comoJwk(ACTIVA), kid: 'kid-inventado' }] };
    assert.deepEqual(comprobar(observado({ jwks })), ['jwks_kid_no_es_huella:kid-inventado']);
  });

  test('JWKS que no contiene la llave activa', () => {
    const jwks = { keys: [comoJwk(ANTERIOR)] };
    assert.deepEqual(comprobar(observado({ jwks })), ['jwks_sin_llave_activa']);
    assert.deepEqual(comprobar(observado({ jwks: { keys: [] } })), ['jwks_sin_llave_activa']);
  });

  test('una versión deshabilitada en Key Vault ya no es una llave conocida', () => {
    const retirada = comoJwk(RETIRADA);
    const jwks = { keys: [comoJwk(ACTIVA), retirada] };
    assert.deepEqual(comprobar(observado({ jwks })), [`jwks_llave_desconocida:${retirada.kid}`]);
  });

  test('sin versiones habilitadas en Key Vault no hay llave activa', () => {
    const problemas = comprobar(observado({ versionesKv: [RETIRADA] }));
    assert.ok(problemas.includes('jwks_sin_llave_activa'));
  });

  test('miembro privado d', () => {
    const conPrivado = { ...comoJwk(ACTIVA), d: 'x' };
    assert.deepEqual(comprobar(observado({ jwks: { keys: [conPrivado] } })), [
      `jwks_miembro_privado:${conPrivado.kid}`,
    ]);
  });

  test('alg, use o kty distintos de RS256/sig/RSA sobre una llave real', () => {
    const cambios = [{ alg: 'none' }, { alg: 'HS256' }, { use: 'enc' }, { kty: 'oct' }, { alg: undefined }];
    for (const cambio of cambios) {
      const llave = { ...comoJwk(ACTIVA), ...cambio };
      assert.deepEqual(
        comprobar(observado({ jwks: { keys: [llave] } })),
        [`jwks_parametros_invalidos:${llave.kid}`],
        JSON.stringify(cambio),
      );
    }
    const sinUse = comoJwk(ACTIVA);
    delete sinUse.use;
    assert.deepEqual(comprobar(observado({ jwks: { keys: [sinUse] } })), [`jwks_parametros_invalidos:${sinUse.kid}`]);
  });

  test('más llaves de las que el emisor publica nunca', () => {
    const jwks = { keys: [comoJwk(ANTERIOR), comoJwk(ACTIVA), comoJwk(ACTIVA)] };
    assert.deepEqual(comprobar(observado({ jwks })), ['jwks_demasiadas_llaves:3']);
  });

  test('un JWKS enorme se rechaza sin tocar sus llaves', () => {
    // Si se recorriera, este Proxy lanzaría al leer cualquier miembro de una llave.
    const trampa = new Proxy({}, { get: () => assert.fail('no debe leer las llaves') });
    const jwks = { keys: Array.from({ length: 10_000 }, () => trampa) };
    assert.deepEqual(comprobar(observado({ jwks })), ['jwks_demasiadas_llaves:10000']);
  });

  test('JWKS que no tiene la forma esperada', () => {
    for (const jwks of [null, [], {}, { keys: 'x' }]) {
      assert.deepEqual(comprobar(observado({ jwks })), ['jwks_malformado']);
    }
    assert.deepEqual(comprobar(observado({ jwks: { keys: [null, comoJwk(ACTIVA)] } })), ['jwks_malformado']);
  });

  test('Content-Type text/html', () => {
    const respuestas = [JSON_OK, { estado: 200, contentType: 'text/html' }];
    assert.deepEqual(comprobar(observado({ respuestas })), ['content_type:text?html']);
  });

  test('estado distinto de 200 (incluida una redirección no seguida)', () => {
    const respuestas = [{ estado: 301, contentType: 'application/json' }, JSON_OK];
    assert.deepEqual(comprobar(observado({ respuestas })), ['http_estado:301']);
  });

  test('certificado de una CA no permitida', () => {
    const emisorCert = { O: 'CA Desconocida' };
    assert.deepEqual(comprobar(observado({ emisorCert })), ['cert_emisor_no_permitido:CA Desconocida']);
    assert.deepEqual(comprobar(observado({ emisorCert: {} })), ['cert_emisor_no_permitido:']);
  });

  test('acumula todos los problemas de una misma observación', () => {
    const problemas = comprobar(
      observado({
        documento: {},
        jwks: { keys: [] },
        respuestas: [{ estado: 500, contentType: 'text/plain' }, JSON_OK],
        emisorCert: { O: 'Otra' },
      }),
    );
    assert.deepEqual(problemas, [
      'http_estado:500',
      'content_type:text?plain',
      'documento_distinto',
      'jwks_sin_llave_activa',
      'cert_emisor_no_permitido:Otra',
    ]);
  });
});

describe('etiqueta', () => {
  test('neutraliza saltos de línea y recorta lo que viene del sitio', () => {
    assert.equal(etiqueta('a\nVEX_MONITOR_OK prod'), 'a?VEX_MONITOR_OK prod');
    assert.equal(etiqueta('x'.repeat(500)).length, 64);
    assert.equal(etiqueta(undefined), 'undefined');
  });
});
