// Reúne lo observado de un objetivo y lo pasa a `comprobar`. Las fuentes (HTTP,
// Key Vault, TLS) se inyectan: las reales están en fuentes.js.
import { comprobar, etiqueta } from './comprobar.js';

// Solo el código o el nombre del error: el mensaje puede traer detalles internos.
const motivo = (error) =>
  etiqueta(typeof error?.code === 'string' ? error.code : (error?.name ?? 'error'));

/**
 * Nunca lanza: un fallo de red o de Key Vault es también un problema
 * (`consulta_fallida:<origen>:<motivo>`), porque no poder comprobar equivale a no estar protegido.
 * @returns {Promise<string[]>}
 */
export async function revisar(objetivo, casPermitidas, fuentes) {
  const { issuer, vault, llave } = objetivo;
  const consultas = {
    documento: fuentes.descargar(`${issuer}/.well-known/openid-configuration`),
    jwks: fuentes.descargar(`${issuer}/jwks.json`),
    keyvault: fuentes.leerVersionesKv(vault, llave),
    certificado: fuentes.emisorDelCertificado(new URL(issuer).hostname),
  };
  const origenes = Object.keys(consultas);
  const resultados = await Promise.allSettled(Object.values(consultas));

  const fallidas = resultados.flatMap((resultado, i) =>
    resultado.status === 'rejected' ? [`consulta_fallida:${origenes[i]}:${motivo(resultado.reason)}`] : [],
  );
  if (fallidas.length > 0) return fallidas;

  const [documento, jwks, versionesKv, emisorCert] = resultados.map((resultado) => resultado.value);
  return comprobar({
    issuer,
    documento: documento.json,
    jwks: jwks.json,
    respuestas: [documento, jwks],
    versionesKv,
    emisorCert,
    casPermitidas,
  });
}
