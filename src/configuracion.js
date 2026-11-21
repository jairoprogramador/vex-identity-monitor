// Lectura y validación de los ajustes de la Function App. Un ajuste inválido lanza:
// el monitor lo convierte en alerta, porque no poder comprobar es no estar protegido.

const HOST_KEY_VAULT = /^[a-z0-9-]{3,24}\.vault\.azure\.net$/;
const NOMBRE = /^[A-Za-z0-9-]{1,127}$/;

function urlHttpsSinRuta(valor, campo) {
  let url;
  try {
    url = new URL(valor);
  } catch {
    throw new Error(`${campo} no es una URL`);
  }
  if (url.protocol !== 'https:' || url.origin !== valor) {
    throw new Error(`${campo} debe ser https://host, sin ruta ni barra final`);
  }
  return url;
}

/** @returns {{nombre: string, issuer: string, vault: string, llave: string}[]} */
export function leerObjetivos(texto) {
  let objetivos;
  try {
    objetivos = JSON.parse(texto ?? '');
  } catch {
    throw new Error('MONITOR_OBJETIVOS no es JSON');
  }
  if (!Array.isArray(objetivos) || objetivos.length === 0) {
    throw new Error('MONITOR_OBJETIVOS debe ser un arreglo con al menos un objetivo');
  }
  return objetivos.map((objetivo, i) => {
    const { nombre, issuer, vault, llave } = objetivo ?? {};
    if (!NOMBRE.test(nombre ?? '')) throw new Error(`objetivo ${i}: nombre inválido`);
    urlHttpsSinRuta(issuer, `objetivo ${nombre}: issuer`);
    if (!HOST_KEY_VAULT.test(urlHttpsSinRuta(vault, `objetivo ${nombre}: vault`).hostname)) {
      throw new Error(`objetivo ${nombre}: vault no es un Key Vault`);
    }
    if (!NOMBRE.test(llave ?? '')) throw new Error(`objetivo ${nombre}: llave inválida`);
    return { nombre, issuer, vault, llave };
  });
}

/** @returns {string[]} */
export function leerCasPermitidas(texto) {
  const cas = (texto ?? '').split(',').map((ca) => ca.trim()).filter(Boolean);
  if (cas.length === 0) throw new Error('MONITOR_CAS_PERMITIDAS está vacío');
  return cas;
}
