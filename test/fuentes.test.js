import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { leerTextoAcotado } from '../src/fuentes.js';

/** Respuesta cuyo cuerpo llega en trozos; `servidos` cuenta los que se llegaron a pedir. */
function respuestaEnTrozos(trozos) {
  const estado = { servidos: 0, cancelado: false };
  const cuerpo = new ReadableStream(
    {
      pull(controlador) {
        if (estado.servidos === trozos.length) return controlador.close();
        controlador.enqueue(new TextEncoder().encode(trozos[estado.servidos++]));
      },
      cancel() {
        estado.cancelado = true;
      },
    },
    { highWaterMark: 0 },
  );
  return { respuesta: new Response(cuerpo), estado };
}

describe('leerTextoAcotado', () => {
  test('devuelve el cuerpo completo si cabe, también justo en el límite', async () => {
    assert.equal(await leerTextoAcotado(new Response('{"keys":[]}')), '{"keys":[]}');
    const { respuesta } = respuestaEnTrozos(['ab', 'cd']);
    assert.equal(await leerTextoAcotado(respuesta, 4), 'abcd');
  });

  test('un cuerpo vacío o ausente es texto vacío', async () => {
    assert.equal(await leerTextoAcotado(new Response(null, { status: 204 })), '');
    assert.equal(await leerTextoAcotado(new Response('')), '');
  });

  test('no parte un carácter que llega repartido entre dos trozos', async () => {
    const bytes = new TextEncoder().encode('ñ');
    const cuerpo = new ReadableStream({
      start(controlador) {
        controlador.enqueue(bytes.slice(0, 1));
        controlador.enqueue(bytes.slice(1));
        controlador.close();
      },
    });
    assert.equal(await leerTextoAcotado(new Response(cuerpo)), 'ñ');
  });

  test('al pasar del límite rechaza y deja de leer', async () => {
    const { respuesta, estado } = respuestaEnTrozos(['aaaa', 'bbbb', 'cccc', 'dddd']);
    await assert.rejects(leerTextoAcotado(respuesta, 5), { code: 'CUERPO_DEMASIADO_GRANDE' });
    assert.equal(estado.cancelado, true);
    assert.ok(estado.servidos < 4, `se pidieron ${estado.servidos} trozos`);
  });
});
