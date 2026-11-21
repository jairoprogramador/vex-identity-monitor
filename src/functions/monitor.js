// Timer de Azure Functions: cada 2 minutos revisa cada objetivo y deja una traza
// VEX_MONITOR_OK o VEX_MONITOR_ALERTA, que las reglas de alerta convierten en aviso.
import { app } from '@azure/functions';
import { leerCasPermitidas, leerObjetivos } from '../configuracion.js';
import * as fuentes from '../fuentes.js';
import { revisar } from '../revisar.js';

app.timer('monitorJwks', {
  schedule: '0 */2 * * * *',
  handler: async (_temporizador, contexto) => {
    let objetivos;
    let casPermitidas;
    try {
      objetivos = leerObjetivos(process.env.MONITOR_OBJETIVOS);
      casPermitidas = leerCasPermitidas(process.env.MONITOR_CAS_PERMITIDAS);
    } catch (error) {
      contexto.error(`VEX_MONITOR_ALERTA configuracion ${error.message}`);
      return;
    }
    await Promise.all(
      objetivos.map(async (objetivo) => {
        const problemas = await revisar(objetivo, casPermitidas, fuentes);
        if (problemas.length > 0) {
          contexto.error(`VEX_MONITOR_ALERTA ${objetivo.nombre} ${problemas.join(' | ')}`);
        } else {
          contexto.log(`VEX_MONITOR_OK ${objetivo.nombre}`);
        }
      }),
    );
  },
});
