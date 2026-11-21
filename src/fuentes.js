// Fuentes reales del monitor: HTTP sin redirecciones, Key Vault con la identidad
// administrada y el certificado TLS del host. Cada una tiene un límite de 10 s,
// y el cuerpo HTTP, un tope de tamaño.
import tls from 'node:tls';
import { DefaultAzureCredential } from '@azure/identity';
import { KeyClient } from '@azure/keyvault-keys';

const LIMITE_MS = 10_000;
// El documento y el JWKS reales no llegan a 2 KiB. El tope acota la memoria y el
// trabajo de parseo si el sitio (o quien lo suplante) responde con un cuerpo enorme.
const LIMITE_CUERPO_BYTES = 64 * 1024;
const credencial = new DefaultAzureCredential();

/**
 * Texto del cuerpo de una respuesta. En cuanto pasa de `limite` bytes deja de leer y
 * rechaza con `code: 'CUERPO_DEMASIADO_GRANDE'` (sale como `consulta_fallida`).
 */
export async function leerTextoAcotado(respuesta, limite = LIMITE_CUERPO_BYTES) {
  const trozos = [];
  let total = 0;
  // Salir del bucle con una excepción cancela el flujo: el resto no se descarga.
  for await (const trozo of respuesta.body ?? []) {
    total += trozo.byteLength;
    if (total > limite) {
      throw Object.assign(new Error(`el cuerpo supera ${limite} bytes`), { code: 'CUERPO_DEMASIADO_GRANDE' });
    }
    trozos.push(trozo);
  }
  return Buffer.concat(trozos).toString('utf8');
}

/** Una redirección no se sigue: llega como estado 3xx y `comprobar` la marca. */
export async function descargar(url) {
  const respuesta = await fetch(url, {
    redirect: 'manual',
    cache: 'no-store',
    signal: AbortSignal.timeout(LIMITE_MS),
  });
  const texto = await leerTextoAcotado(respuesta);
  let json = null;
  try {
    json = JSON.parse(texto);
  } catch {
    // Un cuerpo que no es JSON se compara como null y sale como documento_distinto / jwks_malformado.
  }
  return { estado: respuesta.status, contentType: respuesta.headers.get('content-type') ?? '', json };
}

export async function leerVersionesKv(vault, llave) {
  const cliente = new KeyClient(vault, credencial);
  const opciones = { abortSignal: AbortSignal.timeout(LIMITE_MS) };
  const versiones = [];
  for await (const propiedades of cliente.listPropertiesOfKeyVersions(llave, opciones)) {
    if (!propiedades.enabled) continue;
    const { key } = await cliente.getKey(llave, { ...opciones, version: propiedades.version });
    versiones.push({
      n: Buffer.from(key.n).toString('base64url'),
      e: Buffer.from(key.e).toString('base64url'),
      habilitada: true,
      creada: propiedades.createdOn,
    });
  }
  return versiones;
}

/** Emisor (`issuer`) del certificado que presenta el host; un certificado inválido rechaza. */
export function emisorDelCertificado(host) {
  return new Promise((resolver, rechazar) => {
    const conexion = tls.connect({ host, port: 443, servername: host, timeout: LIMITE_MS }, () => {
      const { issuer } = conexion.getPeerCertificate();
      conexion.end();
      resolver(issuer ?? {});
    });
    conexion.once('timeout', () => conexion.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    conexion.once('error', rechazar);
  });
}
