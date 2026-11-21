# vex-identity-monitor

Monitor independiente del emisor OIDC de vex. Cada 2 minutos compara lo que `id.vexja.com` e `id-dev.vexja.com` publican en Internet con lo que hay en Key Vault, desde una Azure Function que no comparte hosting, DNS ni CI con el sitio.

Por cada objetivo escribe una traza en Application Insights:

- `VEX_MONITOR_OK <objetivo>`: todo coincide.
- `VEX_MONITOR_ALERTA <objetivo> <problema> | <problema>…`: una regla de alerta la convierte en aviso.

Si llega una alerta, sigue el runbook **`runbooks/jwks-alterado.md` de `vex-identity-site`**.

## Qué comprueba

| Problema | Regla |
|---|---|
| `documento_distinto` | El documento de descubrimiento no es, campo a campo, el esperado para ese issuer |
| `jwks_llave_desconocida:<kid>` | Una llave del JWKS no coincide en `n`/`e` con ninguna versión **habilitada** de Key Vault |
| `jwks_kid_no_es_huella:<kid>` | El `kid` no es la huella RFC 7638 de la llave |
| `jwks_sin_llave_activa` | El JWKS no contiene la versión habilitada más reciente |
| `jwks_miembro_privado:<kid>` | Una llave trae `d`, `p`, `q`, `dp`, `dq` o `qi` |
| `jwks_parametros_invalidos:<kid>` | Una llave no es `kty: RSA`, `use: sig`, `alg: RS256` |
| `jwks_demasiadas_llaves:<n>` | El JWKS trae más de 2 llaves (la activa y, en una rotación, la anterior); no se examinan |
| `jwks_malformado` | El JWKS no es `{"keys":[…]}` |
| `http_estado:<n>` / `content_type:<valor>` | Una respuesta no es 200 `application/json` (las redirecciones no se siguen) |
| `cert_emisor_no_permitido:<O>` | El certificado TLS no lo emitió una CA de `MONITOR_CAS_PERMITIDAS` |
| `consulta_fallida:<origen>:<motivo>` | No se pudo consultar el sitio, Key Vault o el certificado: no poder comprobar es no estar protegido. Incluye `CUERPO_DEMASIADO_GRANDE`: una respuesta de más de 64 KiB se deja de leer |
| `configuracion <motivo>` | Ajustes de la Function App inválidos |

## Estructura

| Ruta | Para qué |
|---|---|
| `src/comprobar.js` | Lógica pura: lo observado → lista de problemas |
| `src/configuracion.js` | Lee y valida `MONITOR_OBJETIVOS` y `MONITOR_CAS_PERMITIDAS` |
| `src/revisar.js` | Reúne lo observado de un objetivo (fuentes inyectadas) |
| `src/fuentes.js` | Fuentes reales: `fetch` sin redirecciones y con tope de tamaño, Key Vault con identidad administrada, certificado TLS |
| `src/functions/monitor.js` | *Timer trigger* (`0 */2 * * * *`) |
| `test/` | `node --test` |

`huella` es la misma función que `scripts/lib/jwk.mjs` de `vex-identity-site`; ambas se prueban con el mismo vector (llave fija y `kid` calculado con `openssl`).

## Desarrollo

```sh
npm ci --ignore-scripts
npm test
```

Dependencias fijadas con versión exacta y `package-lock.json`: `@azure/functions`, `@azure/identity`, `@azure/keyvault-keys`. Ninguna otra.

## Despliegue (manual, una vez; después solo `func … publish`)

No hay pipeline de despliegue a propósito: el monitor cambia casi nunca y así no hay credenciales de despliegue en GitHub.

**Requisitos:** `az` con sesión de dueño de la suscripción de **prod** (`az login --tenant <tenant de prod>`), extensiones `application-insights` y `scheduled-query` (`az extension add -n <nombre>`), Azure Functions Core Tools (`func --version` ≥ 4), Node 22 o 24, y 05.02 hecho en dev y prod (existen los vaults, el rol `vex-kv-key-reader` y el workspace `law-vex-identity-prod`).

1. **Recursos.** Produce la Function App (`FUNC`) y su identidad (`PRINCIPAL`).
   ```sh
   export RG=rg-vex-identity-prod
   export LOC=<misma región que el vault de prod>
   export LAW_ID=$(az monitor log-analytics workspace show -g $RG -n law-vex-identity-prod --query id -o tsv)
   export ST=stvexmonprod$RANDOM            # 3–24 minúsculas/dígitos; único
   export FUNC=func-vex-monitor-$RANDOM
   az storage account create -g $RG -n $ST -l $LOC --sku Standard_LRS \
     --allow-blob-public-access false --min-tls-version TLS1_2
   az monitor app-insights component create -g $RG -a appi-vex-monitor -l $LOC --workspace $LAW_ID
   az functionapp create -g $RG -n $FUNC --consumption-plan-location $LOC \
     --runtime node --runtime-version 24 --functions-version 4 --os-type Linux \
     --storage-account $ST --app-insights appi-vex-monitor --assign-identity '[system]'
   export PRINCIPAL=$(az functionapp identity show -g $RG -n $FUNC --query principalId -o tsv)
   echo "$FUNC"      # anótalo
   ```
   Si `az` rechaza `--runtime-version 24`, mira las versiones disponibles con `az functionapp list-runtimes --os linux --query "[?runtime=='node'].version"` y usa `22`.
2. **Permiso de lectura sobre las dos llaves.** Cada vault vive en su tenant: ejecuta la asignación con sesión en el tenant de ese vault. Mientras solo exista un tenant, basta el bucle.
   ```sh
   for AMB in dev prod; do
     az role assignment create --assignee-object-id $PRINCIPAL --assignee-principal-type ServicePrincipal \
       --role vex-kv-key-reader \
       --scope "$(az keyvault show -n kv-vex-identity-$AMB --query id -o tsv)/keys/vex-oidc-signing"
   done
   az role assignment list --assignee $PRINCIPAL --all -o table      # exactamente dos asignaciones
   ```
   > Una identidad administrada solo recibe roles en su propio tenant. Si dev y prod quedan en tenants distintos, el objetivo `dev` necesita otra credencial o un monitor propio: decisión pendiente (ver "Límites").
3. **Medir la CA actual del hosting** (valor de `O=`), para prod y dev:
   ```sh
   echo | openssl s_client -connect id.vexja.com:443 -servername id.vexja.com 2>/dev/null | openssl x509 -noout -issuer
   ```
4. **Ajustes.** El JSON va en un archivo para no pelear con las comillas:
   ```sh
   cat > /tmp/ajustes-monitor.json <<'JSON'
   {
     "MONITOR_OBJETIVOS": "[{\"nombre\":\"prod\",\"issuer\":\"https://id.vexja.com\",\"vault\":\"https://kv-vex-identity-prod.vault.azure.net\",\"llave\":\"vex-oidc-signing\"},{\"nombre\":\"dev\",\"issuer\":\"https://id-dev.vexja.com\",\"vault\":\"https://kv-vex-identity-dev.vault.azure.net\",\"llave\":\"vex-oidc-signing\"}]",
     "MONITOR_CAS_PERMITIDAS": "Google Trust Services,Let's Encrypt"
   }
   JSON
   az functionapp config appsettings set -g $RG -n $FUNC --settings @/tmp/ajustes-monitor.json -o none
   rm /tmp/ajustes-monitor.json
   ```
5. **Publicar.**
   ```sh
   npm ci --ignore-scripts && func azure functionapp publish $FUNC
   ```
   Confirma en el portal (*Function App → Functions*) que aparece `monitorJwks`.
6. **Alertas.** Produce `alerta-jwks-diferente` (severidad 0) y `alerta-monitor-muerto` (severidad 1).
   ```sh
   az monitor action-group create -g $RG -n ag-vex-monitor --short-name vexmon --action email responsable <tu-correo>
   AG=$(az monitor action-group show -g $RG -n ag-vex-monitor --query id -o tsv)
   APPI=$(az monitor app-insights component show -g $RG -a appi-vex-monitor --query id -o tsv)
   az monitor scheduled-query create -g $RG -n alerta-jwks-diferente --scopes $APPI \
     --condition "count 'Q' > 0" --condition-query Q='traces | where message startswith "VEX_MONITOR_ALERTA"' \
     --evaluation-frequency 1m --window-size 5m --severity 0 --action-groups $AG
   az monitor scheduled-query create -g $RG -n alerta-monitor-muerto --scopes $APPI \
     --condition "count 'Q' < 1" --condition-query Q='traces | where message startswith "VEX_MONITOR_OK"' \
     --evaluation-frequency 5m --window-size 15m --severity 1 --action-groups $AG
   ```
7. **Repo.** Privado está bien (no tiene secretos). Commits firmados y protección de `main` con el *check* `pruebas` de `ci.yml`.

### Comprobar que quedó bien

| Prueba | Cómo | Resultado esperado |
|---|---|---|
| Unitarias | `npm test` | Verde |
| Funcionamiento normal | Tras 6 min, en Application Insights → Logs: `traces \| where message startswith "VEX_MONITOR_OK" \| summarize count() by bin(timestamp, 2m)` | Un `OK` por objetivo cada 2 min |
| Alteración en dev | Subir a mano en Cloudflare un despliegue de `vex-identity-dev` con otro `jwks.json` | `VEX_MONITOR_ALERTA dev jwks_llave_desconocida:…` y correo en ≤ 5 min |
| Restauración | Rollback en Cloudflare | Vuelven los `OK` y la alerta se cierra |
| Monitor muerto | `az functionapp stop -g $RG -n $FUNC` durante 20 min | Llega `alerta-monitor-muerto`; luego `az functionapp start` |
| CA no permitida | Quitar una CA de `MONITOR_CAS_PERMITIDAS` | `cert_emisor_no_permitido` |

### Pausar o borrar

- Pausar: primero `az monitor scheduled-query update -g $RG -n alerta-monitor-muerto --disabled true`, luego `az functionapp stop`.
- Borrar: `az functionapp delete`, `az monitor scheduled-query delete` (×2), `az storage account delete`, `az monitor app-insights component delete`. No afecta al emisor ni al portal.

## Límites

- `host.json` desactiva el muestreo de Application Insights: con muestreo, las trazas `VEX_MONITOR_OK` podrían descartarse y disparar `alerta-monitor-muerto`.
- El plan asumía Node 20 (sin soporte): el repo usa Node 24 (`.node-version`, `engines >= 22`).
- Con dev y prod en tenants distintos, la identidad administrada no puede leer el vault del otro tenant (paso 2).
