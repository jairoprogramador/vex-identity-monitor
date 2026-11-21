import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { documentoEsperado, huella } from '../src/comprobar.js';
import { leerCasPermitidas, leerObjetivos } from '../src/configuracion.js';
import { revisar } from '../src/revisar.js';

const OBJETIVO = {
  nombre: 'dev',
  issuer: 'https://id-dev.vexja.com',
  vault: 'https://kv-vex-identity-dev.vault.azure.net',
  llave: 'vex-oidc-signing',
};
const CAS = ['Google Trust Services'];
const LLAVE = { n: 'bW9kdWxv', e: 'AQAB' };
const JWK = { kty: 'RSA', use: 'sig', alg: 'RS256', kid: huella(LLAVE.n, LLAVE.e), ...LLAVE };

/** Fuentes que responden bien; `cambios` sustituye las que la prueba quiere romper. */
function fuentes(cambios = {}) {
  const pedidas = [];
  return {
    pedidas,
    descargar: async (url) => {
      pedidas.push(url);
      const json = url.endsWith('/jwks.json') ? { keys: [JWK] } : documentoEsperado(OBJETIVO.issuer);
      return { estado: 200, contentType: 'application/json', json };
    },
    leerVersionesKv: async (vault, llave) => {
      pedidas.push(`${vault}#${llave}`);
      return [{ ...LLAVE, habilitada: true, creada: new Date('2026-06-01') }];
    },
    emisorDelCertificado: async (host) => {
      pedidas.push(`tls:${host}`);
      return { O: 'Google Trust Services' };
    },
    ...cambios,
  };
}

describe('revisar', () => {
  test('consulta las dos URL del issuer, su vault y su certificado', async () => {
    const dobles = fuentes();
    assert.deepEqual(await revisar(OBJETIVO, CAS, dobles), []);
    assert.deepEqual(dobles.pedidas.sort(), [
      'https://id-dev.vexja.com/.well-known/openid-configuration',
      'https://id-dev.vexja.com/jwks.json',
      'https://kv-vex-identity-dev.vault.azure.net#vex-oidc-signing',
      'tls:id-dev.vexja.com',
    ]);
  });

  test('entrega a comprobar lo observado (un JWKS ajeno sale como problema)', async () => {
    const descargar = async () => ({ estado: 200, contentType: 'application/json', json: { keys: [] } });
    assert.deepEqual(await revisar(OBJETIVO, CAS, fuentes({ descargar })), [
      'documento_distinto',
      'jwks_sin_llave_activa',
    ]);
  });

  test('un fallo de Key Vault es un problema, no una excepción', async () => {
    const leerVersionesKv = async () => {
      throw Object.assign(new Error('Forbidden\ncon detalle interno'), { code: 'Forbidden' });
    };
    assert.deepEqual(await revisar(OBJETIVO, CAS, fuentes({ leerVersionesKv })), [
      'consulta_fallida:keyvault:Forbidden',
    ]);
  });

  test('informa de todas las consultas fallidas sin copiar el mensaje del error', async () => {
    const descargar = async () => {
      throw new DOMException('The operation timed out', 'TimeoutError');
    };
    const emisorDelCertificado = async () => {
      throw Object.assign(new Error('x'), { code: 'CERT_HAS_EXPIRED' });
    };
    assert.deepEqual(await revisar(OBJETIVO, CAS, fuentes({ descargar, emisorDelCertificado })), [
      'consulta_fallida:documento:TimeoutError',
      'consulta_fallida:jwks:TimeoutError',
      'consulta_fallida:certificado:CERT_HAS_EXPIRED',
    ]);
  });
});

describe('configuración', () => {
  const texto = JSON.stringify([OBJETIVO]);

  test('lee los objetivos y las CA permitidas', () => {
    assert.deepEqual(leerObjetivos(texto), [OBJETIVO]);
    assert.deepEqual(leerCasPermitidas(" Google Trust Services, Let's Encrypt ,"), [
      'Google Trust Services',
      "Let's Encrypt",
    ]);
  });

  test('rechaza ajustes ausentes o con forma incorrecta', () => {
    assert.throws(() => leerObjetivos(undefined), /no es JSON/);
    assert.throws(() => leerObjetivos('[]'), /al menos un objetivo/);
    assert.throws(() => leerObjetivos('[null]'), /nombre inválido/);
    assert.throws(() => leerCasPermitidas(' , '), /vacío/);
    assert.throws(() => leerCasPermitidas(undefined), /vacío/);
  });

  test('rechaza issuers y vaults que no son https://host exactos', () => {
    const con = (cambios) => JSON.stringify([{ ...OBJETIVO, ...cambios }]);
    assert.throws(() => leerObjetivos(con({ issuer: 'http://id-dev.vexja.com' })), /issuer debe ser https/);
    assert.throws(() => leerObjetivos(con({ issuer: 'https://id-dev.vexja.com/' })), /issuer debe ser https/);
    assert.throws(() => leerObjetivos(con({ issuer: 'id-dev.vexja.com' })), /issuer no es una URL/);
    assert.throws(() => leerObjetivos(con({ vault: 'https://kv.example.com' })), /no es un Key Vault/);
    assert.throws(() => leerObjetivos(con({ llave: 'a/b' })), /llave inválida/);
  });
});
