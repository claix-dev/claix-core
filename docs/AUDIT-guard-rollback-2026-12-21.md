# Auditoría de Claix Core: Guard y Rollback

> Historical audit of commit `8a1eab4` (0.2.0). Current Guard, Rollback, Retrieve and task-undo contracts are in [guards.md](guards.md), [rollbacks.md](rollbacks.md), [retrieve.md](retrieve.md) and the README. Do not treat the findings below as the current product surface.

> **Estado (21 dic 2026): corregido en 0.2.0.** Todos los hallazgos de Core (C1-C7, H1-H13, M1-M17, L1-L21) están arreglados, cada uno con su test de regresión (e2e en PostgreSQL, MySQL y MariaDB; SQL Server solo con tests unitarios, sin servidor). La sección Cloud es informativa y no se corrige aquí. El detalle de cada cambio está en el CHANGELOG. Las descripciones de abajo se conservan tal como se auditaron.

- **Commit auditado:** `8a1eab4` (`@claix-dev/core` 0.2.0)
- **Fecha:** 21 dic 2026
- **Alcance:** Guard (parsers, pipeline de check, aprobaciones, tenant, `execute_on_allow`), Rollback (captura, emisión, verify, apply, store, webhook) en los 5 motores, y la superficie externa (REST, MCP, CLI, config, Docker, docs).

Auditoría de solo lectura: no se modificó ningún fichero del repo salvo este informe. Las reproducciones se hicieron con scripts desechables contra MySQL 8.4, MariaDB 11, PostgreSQL 17 y SQLite. SQL Server solo se revisó sin servidor (analizador e inliner).

## Cómo usar este informe

- Los hallazgos están **deduplicados**: varios auditores encontraron el mismo bug y aquí aparece una sola vez, con los IDs originales entre corchetes.
- **Orden de severidad:** Crítico, Alto, Medio, Bajo.
- **Etiquetas:**
  - **CONFIRMADO:** reproducido, o demostrado sin ambigüedad leyendo el código.
  - **SOSPECHADO:** razonado pero no ejecutado.
- **Orden de arreglo recomendado:**
  1. Todos los críticos.
  2. Luego H1–H4 y H8–H9.
  3. El resto.
- **Para cada arreglo:**
  - Añade un test de regresión que falle antes del cambio.
  - Si toca un motor, añade también un caso e2e.

## Estado de la base

| Comprobación | Resultado |
|---|---|
| `npm run typecheck` | Limpio. |
| `npm test` | 308 pasan, 0 fallan, 28 omitidos (los 28 son e2e que necesitan base de datos). |
| e2e de solo lectura (`test/e2e.test.ts` + `test/e2e-execute.test.ts`) en PG 17, MySQL 8.4 y MariaDB 11 con semilla limpia | 26/26 en cada motor. |
| e2e de escritura (`CLAIX_E2E_WRITE=1`, `test/e2e-execute.test.ts`) | 3/3 en cada motor. |
| Lint | No hay script de lint. |

**Ojo:** los tests existentes pasan pero no cubren casi ninguno de los bugs de abajo. Por ejemplo, no hay ningún test de rollback MySQL con DECIMAL, DATETIME o TIMESTAMP.

---

## CRÍTICOS

### C1 · El agente puede aprobar su propia escritura `needs_approval` · CONFIRMADO [SRV-1, GUARD-1]

**Dónde:**
- `src/guard/handler.ts:127-148` y `189-216`.
- `src/guard/approval.ts:18-37`.
- `src/mcp.ts:63` (el tool documenta `decision_id` como entrada).
- `src/server.ts:118-126`.

**Problema:**
- "Canjear" una decisión es simplemente repetir `/check-sql` con `decision_id` y la misma API key. No existe ningún endpoint, credencial ni estado en el que una persona apruebe.
- Con `execute_on_allow`, Core ejecuta la escritura en ese mismo momento.
- El test `test/guard/execute-on-allow.test.ts:127-160` hace exactamente esto y lo da por bueno.
- La aprobación no está ligada a actor, tenant ni revisión del guard. Vive solo en memoria, así que se pierde al reiniciar y no se comparte entre réplicas.
- Las docs dicen lo contrario: `docs/guards.md:36,92` y `README.md:114,224-225` afirman que la escritura "se para en una persona".

**Repro:**
1. Guard con `needs_approval_when: true`, `execute_on_allow: true`, `rollback: true`.
2. `POST /check-sql {"sql":"delete from orders where id = 1"}` devuelve `needs_approval`.
3. Repetir la llamada con `"decision_id":"<id>"` devuelve `allow`, `executed: true`, y la fila queda borrada.
4. Por MCP (`claix_guard_check`) pasa lo mismo.

**Impacto:** cualquier regla `needs_approval_when` es solo un aviso.

**Arreglo:**
- Añadir un paso de aprobación separado: `POST /approvals/:id/approve` (y `/reject`) con una credencial de aprobador distinta de la del agente, o un token firmado con HMAC que el agente no pueda fabricar.
- Guardar el estado `pending → approved | rejected` junto con quién aprobó y cuándo.
- `/check-sql` con `decision_id` solo se acepta si el estado es `approved`.
- Ligar la aprobación a tenant, actor, revisión del guard e IDs de regla.
- Persistir en el índice SQLite.
- Actualizar el test, que hoy valida el bug.

### C2 · SQL Server + `execute_on_allow`: inyección por comentario ejecuta SQL que Guard no vio · CONFIRMADO (sin servidor) [RB-1]

**Dónde:**
- `src/guard/execute.ts:135-136`.
- `src/guard/session.ts:282-313` (`inlineParams`).
- `src/guard/mysql.ts:1036` (solo deniega si `used > params.length`).

**Problema:**
- `inlineParams` sustituye `?` fuera de comillas `'` y `"`, pero no reconoce comentarios `--` ni `/* */`.
- El tokenizer de Guard sí ignora los comentarios, así que un `?` dentro de un comentario no cuenta como parámetro.
- Los parámetros sobrantes se aceptan.

**Repro:**
1. Sentencia `UPDATE dbo.accounts SET flag = 1 WHERE id = 1 -- ?` con params `["x\nDROP TABLE dbo.audit_log --"]`.
2. Guard ve un UPDATE de una fila y lo permite.
3. El texto que llega a SQL Server es `... WHERE id = 1 -- N'x`, un salto de línea y `DROP TABLE dbo.audit_log --'`.
4. El DDL no suma filas, el recuento da 1 y se hace COMMIT.
5. La variante `/* ? */` con `["*/ DELETE FROM dbo.audit_log /*"]` funciona igual.

**Impacto:** SQL arbitrario con las credenciales de escritura. Como efecto lateral, los parámetros `@p` legítimos fallan siempre con "too many parameters", así que `execute_on_allow` con parámetros no funciona en SQL Server.

**Arreglo:**
- Enlazar los parámetros vía RPC TDS (`sp_executesql` con parámetros tipados) en lugar de inlinarlos.
- Como mínimo:
  - que `inlineParams` salte comentarios e identificadores `[...]` igual que el tokenizer;
  - exigir `used === params.length`;
  - rechazar cualquier comentario en el SQL que se va a ejecutar.

### C3 · MySQL: `LIMIT` sin `ORDER BY` por PK se salta la cobertura de las reglas allow · CONFIRMADO [GUARD-2]

**Dónde:**
- `src/guard/check.ts:692-705`: `covered = hit === counted`, con `counted = min(row_count, cap)`.
- `src/guard/mysql.ts:1430-1440`.

**Problema:** Guard cuenta las filas permitidas entre todas las que casan con el `WHERE` y compara contra el `LIMIT`. Si hay `n` filas permitidas, la sentencia se da por "cubierta" aunque MySQL elija otras filas.

**Repro:**
1. Guard `delete` con `execute_on_allow: true` y `allow(old.owner = 'me')`.
2. Filas: ids 1–2 de `other`, ids 3–4 de `me`.
3. `DELETE FROM items LIMIT 2` se permite y se ejecuta; se borran las filas 1 y 2.
4. Además, `pksHash` es `null` cuando aplica el cap, así que la aprobación no detecta drift.

**Arreglo:** exigir `hit == row_count` sin cap, o denegar cualquier `LIMIT` que no vaya con `ORDER BY` sobre la PK completa.

### C4 · MySQL/MariaDB: `"…"` se lee como columna pero MySQL lo lee como texto · CONFIRMADO [GUARD-3, PARSE-2]

**Dónde:**
- `src/guard/dialect.ts:62` (`doubleQuoteIdent: true` en el perfil MySQL).
- `src/guard/mysql.ts:218-224`.
- `src/guard/mysql.ts:1338` (se re-emite con backticks, es decir, como columna).

**Problema:** sin `ANSI_QUOTES`, que es el `sql_mode` por defecto, y ni el preflight ni `withMysqlWrite` lo fijan, MySQL interpreta `"x"` como un literal de texto.

**Repro:**
1. Mismo guard que C3; todas las `note` son NULL.
2. `DELETE FROM items WHERE (id = 3 AND "note" IS NULL) OR (id = 1 AND "note" IS NOT NULL)`.
3. Guard evalúa la fila 3 (propia). La ejecución borra la fila 1 (ajena).
4. Ambos recuentos dan 1, así que la comprobación de filas pasa.

**Impacto:** bypass de cualquier regla por fila.

**Arreglo:** en el perfil MySQL/MariaDB, tratar `"…"` como string con las mismas reglas que `'…'`, o denegarlo salvo que `ANSI_QUOTES` esté fijado en todas las sesiones. Hay que actualizar el test de `test/guard/mysql.test.ts` que espera `SET status = "x"` como update.

### C5 · Upsert y `REPLACE` solo buscan conflictos por PK · CONFIRMADO [GUARD-4]

**Dónde:**
- `src/guard/mysql.ts:1466-1514` (join solo por PK).
- `src/guard/check.ts:882-906` (las filas borradas por `REPLACE` se construyen igual).

**Problema:** MySQL `ON DUPLICATE KEY UPDATE`, `REPLACE`, SQLite `INSERT OR REPLACE` y SQLite `ON CONFLICT(email)` resuelven el conflicto contra cualquier índice único. El preflight no encuentra la fila en conflicto, así que ni las reglas update/delete ni el tenant la ven.

**Repro** (tenant `A`, tabla con `email` único):
- `INSERT … VALUES (100,'victim@b.com','A','user') ON DUPLICATE KEY UPDATE role='pwned'` se permite, aunque el `UPDATE` directo de esa fila da `tenant_mismatch`. Al ejecutarlo cambia el admin del tenant B.
- `REPLACE` se permite y borra el admin de B.
- En SQLite con `execute_on_allow`, Core lo ejecuta él mismo. El recuento de SQLite da 1 y la comprobación de filas pasa.

**Arreglo:** hacer el join contra todos los índices únicos más el target declarado en `ON CONFLICT`, o denegar estas sentencias cuando la tabla tenga índices únicos además de la PK.

### C6 · Se permiten `SET` de sesión que cambian cómo se interpreta el SQL · CONFIRMADO [GUARD-5]

**Dónde:**
- `src/guard/pg.ts:520-529`: cualquier otro `SET` se clasifica como `session`.
- `src/guard/mysql.ts:901`: `NAMES`, `CHARSET` y `TIME_ZONE` se clasifican como `session`.
- `src/guard/check.ts:442`.

**Problema:** se permiten, entre otros:
- PostgreSQL: `standard_conforming_strings`, `backslash_quote`, `client_encoding`, `timezone`, `datestyle`, `transaction_read_only`.
- MySQL: `SET NAMES`, `SET time_zone`.

**Repro (PostgreSQL):**
1. `SET standard_conforming_strings = off` → allow (`session_statement`).
2. ``UPDATE tickets SET note = 'x\' WHERE id = 3 --' WHERE id = 1`` → allow: Guard lo lee como un update de la fila 3.
3. El agente ejecuta las dos en su propia conexión y se actualiza la fila 1, que es de `other`.

**Arreglo:** permitir solo una lista corta de ajustes inocuos y bloquear todos los demás.

### C7 · Rollback MySQL: `apply` corrompe `DATETIME(fsp)` y lo marca como "applied" · CONFIRMADO [MYSQL-RB-1]

**Dónde:**
- `src/guard/rollback/mysql.ts:32` y `291-296` (las columnas temporales no guardan el fsp).
- `src/guard/rollback/mysql.ts:764-766` (`CAST(... AS ${col.sqlType})`).
- `src/guard/rollback/apply.ts:58-60` y `80-98`.

**Problema:**
- `CAST(x AS datetime)` tiene precisión 0. MySQL redondea `12:34:56.789012` a `12:34:57` y MariaDB lo trunca a `12:34:56`.
- Ninguno avisa, ni siquiera con `STRICT_ALL_TABLES`.

**Repro:**
1. `CREATE TABLE ev6(id int PK, d6 datetime(6), note varchar(10))` con `d6 = '2023-05-05 12:34:56.789012'`.
2. `DELETE FROM ev6 WHERE id=1`.
3. Verify devuelve `ready_to_revert`.
4. `applyRollback` devuelve `{ok:true,status:"applied"}`, pero el valor vivo es `...12:34:57.000000` en MySQL o `...56.000000` en MariaDB.
5. Un verify posterior devuelve `drifted`.
6. El procedimiento manual sí falla correctamente.

**Impacto:** corrupción silenciosa de datos al deshacer, registrada como aplicada y sin posibilidad de reintentar.

**Arreglo:** guardar el fsp (de `DATETIME_PRECISION` o del sufijo de `COLUMN_TYPE`) y emitir `CAST(... AS DATETIME(fsp))`, o asignar el literal directamente. Arreglar también H3.

---

## ALTOS

### H1 · Una sola API key da acceso a todo, incluidas la escritura de políticas y el apply · CONFIRMADO [SRV-2, RB-3]

**Dónde:**
- `src/server.ts:79-84`: la misma key vale para todas las rutas.
- `src/server.ts:154-162`: `/guards/author` y `/data-map`.
- `src/server.ts:128-138`: `/rollback/:id/apply`.

**Problema:** la key con la que el agente llama a `/check-sql` y `/mcp` también sirve para:
- Reescribir guards con `/guards/author` y `"save": true`. Se escribe `guards/*.yaml` y se recarga en caliente (`author/handler.ts:283-288`).
- Sobrescribir `data-map.yaml`.
- Aplicar rollbacks.

Además, los comentarios del esquema y el data map entran en el prompt de autoría (`author/context.ts`). Con `save:true`, lo que produzca el modelo entra en vigor sin revisión.

**Impacto:** el agente puede reescribir la política que lo limita, o deshacer escrituras de otros.

**Arreglo:**
- Separar scopes: `CLAIX_API_KEY` para el agente (check-sql, retrieve, mcp) y `CLAIX_ADMIN_KEY` para autoría, data-map, apply y aprobaciones (enlaza con C1).
- O desactivar los endpoints de administración salvo que se habiliten explícitamente.
- Considerar que `save:true` guarde solo borradores.

### H2 · Editar un guard con `/guards/author` lo reactiva y borra sus ajustes de rollback y ejecución · CONFIRMADO [SRV-3]

**Dónde:**
- `src/guard/author/handler.ts:165-188`: `guardDocument` solo escribe description, operation, prompt, needs_approval_prompt y rules.
- `src/guard/author/handler.ts:270-288`.

**Problema:** en cada edición se pierden estos campos, y luego el fichero se recarga en caliente:
- `enabled: false`
- `rollback` / `rollback_enabled`
- `rollback_scope`
- `rollback_max_rows`
- `execute_on_allow`
- `tables`

**Repro:** editar `orders-delete`. Antes: `{enabled:false, rollback:true, scope:'rows_only', exec:true}`. Después: `{enabled:true, rollback:false, scope:'strict', exec:false}`.

**Arreglo:** partir del documento YAML existente y sustituir solo `rules`, `prompt`, `description` y `needs_approval_prompt`, conservando el resto de claves del guard. Añadir un test de regresión.

### H3 · El apply de MySQL descarta todas las comprobaciones de seguridad del procedimiento · CONFIRMADO [MYSQL-RB-3]

**Dónde:**
- `src/guard/rollback/apply.ts:44-62`: `mysqlCasStatements` solo conserva las líneas `INSERT INTO`, `UPDATE` y `DELETE FROM`.
- `src/guard/rollback/apply.ts:80-98`.

**Problema:** se descartan:
- El verify de post-imagen `verify(r, r.before)` (`rollback/mysql.ts:847-849`).
- La comprobación de triggers y FK entrantes (`unsafeTable`).
- La identidad de tabla (`tableId`).
- La huella de columnas y el número de columnas.
- `competingUnique` en upserts.
- Los pre-locks `FOR UPDATE` (`rollback/mysql.ts:776-813`).

El test `rollback-apply.test.ts:161-185` incluso afirma que el SELECT de verify se descarta.

**Repro (ambos servidores):**
- Crear `CREATE TRIGGER ... AFTER UPDATE` después de la escritura: el apply tiene éxito y el trigger se dispara.
- Recrear la tabla (nuevo `table_id`): el apply tiene éxito.
- `ALTER TABLE ... MODIFY name varchar(5)`: el apply tiene éxito.

**Impacto:** es lo que convierte C7 y H6 en fallos silenciosos.

**Arreglo:** que el apply ejecute el bloque comprobado completo, en este orden:
1. Comprobaciones de metadatos.
2. Pre-verify con `FOR UPDATE`.
3. DML.
4. Post-verify comparando el hex seleccionado en Node, con ROLLBACK si no coincide.

Otra opción es ejecutar el cuerpo del procedimiento almacenado. Actualizar el test.

### H4 · `CAST(... AS timestamp)` es SQL inválido en MySQL/MariaDB · CONFIRMADO [MYSQL-RB-2]

**Dónde:** `src/guard/rollback/mysql.ts:32`, `295`, `764-766`.

**Problema:** `ER_PARSE_ERROR` en ambos servidores. Afecta a cualquier DELETE sobre una tabla con TIMESTAMP, a cualquier UPDATE que cambie un TIMESTAMP y a la rama insert de los upserts.
- En el script manual falla el `CREATE PROCEDURE`.
- El apply devuelve 500.
- La captura, en cambio, informa `rollback: ready`, y con `execute_on_allow` la escritura ya está confirmada.

**Arreglo:** emitir `CAST(... AS DATETIME(fsp))` también para TIMESTAMP, con la sesión fijada a `time_zone='+00:00'` (ver H7).

### H5 · Las post-imágenes predichas de DECIMAL y DATETIME no se normalizan · CONFIRMADO [MYSQL-RB-4]

**Dónde:**
- `src/guard/rollback/mysql.ts:325-339` (decimal) y `340-345` (temporal).
- `src/guard/rollback/mysql.ts:692-701` (`changed()`).

**Problema:** MySQL guarda exactamente `scale` dígitos en DECIMAL y exactamente `fsp` dígitos fraccionarios en DATETIME. Core compara el literal tal cual lo escribió el agente.

**Repro:**
- `UPDATE prod SET price = 10` sobre `decimal(10,2)`: se guarda `10.00`, verify da `drifted` y apply devuelve 409.
- `datetime(3)` con `'2024-01-01 10:00:00'`: drifted.
- `datetime` con `'...00.6'`: MySQL guarda `00:00:01` y MariaDB `00:00:00`; drifted en ambos.

**Impacto:** el rollback nunca se puede aplicar, y con `execute_on_allow` la escritura ya se confirmó.

**Arreglo:**
- Rellenar DECIMAL hasta exactamente `scale` dígitos (normalizando `-0`) y rechazar el redondeo y el overflow.
- Rellenar DATETIME hasta exactamente `fsp` dígitos y rechazar dígitos extra distintos de cero.
- O calcular la post-imagen en el servidor dentro de la sesión fijada.

Referencia: Claix Cloud ya lo implementa así (`decimalText` / `temporalText`).

### H6 · Se aceptan columnas `ON UPDATE CURRENT_TIMESTAMP` · CONFIRMADO [MYSQL-RB-5]

**Dónde:** `src/guard/rollback/mysql.ts:236-241` (`allowedExtra` acepta `on update CURRENT_TIMESTAMP`) y `699-700`.

**Problema:**
- **MySQL:** el servidor actualiza esa columna sola en cada UPDATE.
  - Resultado: falso drift.
  - Si la escritura cae en el mismo segundo, el apply 1,5 s después restaura `qty` pero deja `updated_at` distinto, y aun así marca "applied".
- **MariaDB:** escribe el EXTRA en minúsculas (`on update current_timestamp()`), que no casa con la allowlist, así que todo se deniega con `rollback_ambiguous_dml`. Los dos servidores se comportan distinto.

**Arreglo:** rechazar las columnas `on update` sin distinguir mayúsculas, salvo que la sentencia las asigne explícitamente. Aceptar las columnas que solo tienen DEFAULT en ambos servidores.

### H7 · La sesión de escritura de `execute_on_allow` y de `apply` no replica los ajustes del preflight · CONFIRMADO [GUARD-6, MYSQL-RB-6, MYSQL-RB-11]

**Dónde:** `src/db/target.ts:268-271` y `295-320`, comparado con `src/guard/session.ts:586-603`. También `src/guard/rollback/mysql.ts:851-853` (cabecera del script).

**Problema:**
- **PostgreSQL:** la sesión de escritura no fija `timezone`, `standard_conforming_strings` ni `search_path`.
- **MySQL:** la sesión de escritura y la de apply no fijan `sql_mode` ni `time_zone`, y la cabecera del script manual tampoco fija `time_zone`.

**Repro:**
- BD con timezone `Asia/Tokyo` y la regla `new.starts_at >= 2026-01-01T00:00Z`. `SET starts_at='2026-01-01 02:00'` se permite y guarda `2025-12-31 17:00 UTC`, que viola la regla.
- MySQL con una sesión en `+05:00`: el DML de apply afecta a 0 filas (con `+00:00` afecta a 1), y el script manual falla.

**Arreglo:** aplicar la misma lista de `SET LOCAL` / `SET SESSION` dentro de la transacción de escritura y de apply, y en la cabecera del script. Si no se puede fijar, rechazar la ejecución cuando los ajustes del servidor difieran.

### H8 · Preflight y ejecución serializan los parámetros de forma distinta · CONFIRMADO [GUARD-7, RB-6, RB-10]

**Dónde:**
- `src/guard/execute.ts:110`, `135`, `150`.
- `src/guard/session.ts:130-136`, `538-542` (`pgParam`).
- `src/db/sqlite.ts:132`.

**Problema:**
- **PostgreSQL:** un parámetro objeto se manda como JSON en el preflight, pero en la ejecución postgres.js lo convierte en `"[object Object]"`. La regla se evaluó sobre un valor que nunca se escribe, y el rollback después da 409.
- **SQLite:**
  - En el preflight, `5` se escribe en el SQL como entero; en la ejecución se enlaza `5.0` como float. Sobre una columna TEXT eso casa con filas distintas con el mismo recuento.
  - Los parámetros con nombre (`:v`, `@v`) quedan sin enlazar.
- **SQL Server:** ver C2 (`?` sobre SQL con `@name`).

**Arreglo:** una sola función de serialización de parámetros compartida por preflight y ejecución. Rechazar parámetros que no sean primitivos y parámetros con nombre que no se puedan enlazar.

### H9 · Las reglas no se re-evalúan entre preflight y ejecución, y la pre-imagen puede quedar obsoleta · CONFIRMADO [GUARD-8, RB-2, MYSQL-RB-9]

**Dónde:**
- `src/guard/handler.ts:350-366`.
- `src/guard/execute.ts:100-168`.
- `src/guard/rollback/verify.ts` (solo sondea la post-imagen).
- `src/guard/rollback/apply.ts:171-199`.

**Problema:**
- Las reglas y la pre-imagen se evalúan en un snapshot READ ONLY aparte.
- La ejecución solo compara el número de filas, no las PK ni los valores.
- El apply solo comprueba que lo vivo coincide con la post-imagen.

**Repro (SQLite):**
1. El check captura `qty=20`.
2. Otro proceso pone `qty=15`.
3. El agente escribe `qty=7`.
4. `POST /rollback/<id>/apply` devuelve 200 y deja `qty=20`. El 15 legítimo se pierde sin aviso.

Con `execute_on_allow`, un cambio concurrente (por ejemplo `status → paid`) también se confirma.

**Arreglo:**
- Hacer el preflight dentro de la transacción de escritura: bloquear las filas, re-evaluar, comparar el hash de PK (por ejemplo vía `RETURNING`) y la pre-imagen, y solo entonces COMMIT.
- Si el agente escribe por su cuenta, marcar la pre-imagen como "no verificada" y rechazar el apply automático.

### H10 · Los límites de `recent_actions` no son atómicos · CONFIRMADO [GUARD-9]

**Dónde:** `src/guard/check.ts:640-642` y `740`; `src/trace.ts:113-116` (el evento se registra después de decidir y ejecutar).

**Repro:** `max_rows: 1` por hora con `execute_on_allow`: 4 DELETE concurrentes de una fila se permiten y se ejecutan todos.

**Arreglo:**
- Reservar el hueco de forma síncrona antes de cualquier `await` (un lock por clave o un evento pendiente) y liberarlo si se deniega.
- Usar un store atómico compartido si hay varias réplicas.

### H11 · Los upserts se saltan `max_rows` / `max_sum` del lado UPDATE · CONFIRMADO [GUARD-10]

**Dónde:** `src/guard/check.ts:740` (los límites solo se aplican a las reglas insert); la rama de conflicto en `759-881` nunca los llama.

**Repro:**
- Límite `max_sum` de `balance` con `abs_delta ≤ 100/día`.
- El `UPDATE` a 1000000 se deniega.
- `INSERT … ON CONFLICT (id) DO UPDATE SET balance=1000000` se permite.

**Arreglo:** aplicar los límites a las reglas update con las filas en conflicto, y registrar sus sumas.

### H12 · Los mensajes de error filtran datos de otras tablas y detalles internos · CONFIRMADO [GUARD-11, SRV-15, RB-12]

**Dónde:**
- `src/guard/handler.ts:172-186`.
- `src/guard/session.ts:630-632` (hasta 240 caracteres del error bruto de la BD).
- `src/guard/execute.ts:84-89`.
- `src/guard/rollback/apply.ts:216-221`.
- `src/guard/author/handler.ts:218` (host:port).
- `src/llm.ts:108-109` (cuerpo del proveedor de IA).

**Repro:** `UPDATE tickets … WHERE id = (SELECT val::int FROM secrets WHERE id=1)` devuelve `check_failed … invalid input syntax for type integer: "sk_live_TOPSECRET"`. Las subconsultas de una escritura pueden leer cualquier tabla.

**Arreglo:**
- Devolver solo el código y el mensaje mapeado; registrar el detalle bruto en el servidor bajo el `decision_id`.
- Restringir qué tablas puede leer una escritura.

### H13 · Validador Retrieve MySQL: sus límites de string no coinciden con `NO_BACKSLASH_ESCAPES` · CONFIRMADO (divergencia); explotación bloqueada hoy por el wrapper [PARSE-1]

**Dónde:**
- `src/retrieve/sql-guard-mysql.ts:147-150` y el mismo bug en `src/retrieve/scope-rewrite.ts:829`.
- La sesión que activa el modo: `src/retrieve/run.ts:143`.

**Problema:**
- El validador y el reescritor de row-scope tratan `\` dentro de `'…'` como escape.
- La sesión de Retrieve activa `NO_BACKSLASH_ESCAPES`, así que MySQL lo trata como un carácter normal.
- Los dos parsers discrepan en dónde acaba el string.

**Verificación propia en MySQL 8.4 y MariaDB 11 con mysql2:**
- El validador **acepta** `select o.id, o.amount from shop.orders o where o.status = '\' union select c.id, c.credit_limit from shop.customers c -- '`. Para él, todo el `union` está dentro de un string.
- Aun así, ninguna variante aceptada llega a ejecutarse: `runSelect` envuelve la consulta como `select * from (<sql>) as claix_q limit N`.
  - Con un `\'` de desfase, al final de la consulta uno de los dos parsers siempre queda dentro de un string.
  - Como el validador exige un string cerrado, la BD queda dentro de un string o de un comentario, se traga el `)` del wrapper y da un error de sintaxis.
  - Las variantes que intentan reequilibrarlo (comentario de bloque, una segunda `'\'`, un salto de línea) las rechaza el validador.

**Impacto:**
- Hoy, sin fuga extremo a extremo.
- La protección es accidental: si cambia el wrapper o el SQL validado se usa en otro sitio, se convierte en una lectura de cualquier tabla y en un salto del aislamiento entre tenants.

**Arreglo:** en ambos sitios, tratar `\` como un carácter normal dentro de strings (solo `''` escapa) o rechazar cualquier `\` dentro de un string. Tests de regresión: `'\' union …` y `'a\' or 1=1 -- '`.

---

## MEDIOS

### M1 · El id de rollback acepta comodines `LIKE` (`%`, `_`) · CONFIRMADO [SRV-4, RB-3]

**Dónde:** `src/guard/rollback/store.ts:426-430` (`like ${id}%` sin escapar). Se alcanza desde `server.ts:128`, `mcp.ts:149` y los comandos de CLI `show`/`rm`/`apply`.

**Repro:**
- `POST /rollback/%25/apply` aplica el único rollback que hay guardado.
- Con varios, los patrones `_` y `%` sirven para enumerar.

**Arreglo:**
- Escapar los metacaracteres y usar `ESCAPE '\'`.
- Aceptar solo hex o UUID con un prefijo mínimo de 8 caracteres.
- Mejor aún, exigir coincidencia exacta en REST y MCP.
- Ligar el apply al tenant y al actor del registro.

### M2 · Batch JSON-RPC sin límite y aprobaciones en memoria sin límite · CONFIRMADO [SRV-5]

**Dónde:**
- `src/mcp.ts:209-211`: `Promise.all` sobre todo el batch.
- `src/db/target.ts:84-114`: una conexión nueva por check, sin pool.
- `src/guard/approval.ts:21-24`: `Map` sin tope.

**Repro:** una sola petición `/mcp` de menos de 256 KiB con 1.871 llamadas a `claix_guard_check` abre unas 1.900 conexiones y deja 1.871 aprobaciones en memoria.

**Arreglo:**
- Limitar el tamaño del batch, por ejemplo a 20, o rechazar batches a partir del protocolo 2025-06-18.
- Añadir un límite global de sesiones de BD concurrentes.
- Poner un tope a las aprobaciones.

### M3 · El cuerpo de la petición se carga entero en memoria antes de comprobar el límite · CONFIRMADO [SRV-6]

**Dónde:** `src/http.ts:15-18` (solo comprueba el `content-length` declarado); `src/server.ts:165-166` (`/mcp` no comprueba nada antes).

**Repro:** un POST chunked de 200 MiB a `/guards/author` hace crecer la memoria unos 406 MiB antes de devolver 413.

**Arreglo:** leer el cuerpo como stream y abortar al pasar de `maxBytes`, con el middleware `bodyLimit` de Hono o un contador. Aplicarlo también a `/mcp`.

### M4 · PostgreSQL: escritura y apply pueden confirmar después de haber informado de un fallo · CONFIRMADO (apply), SOSPECHADO (escritura) [SRV-7, RB-4]

**Dónde:**
- `src/db/target.ts:267-292`.
- `src/guard/rollback/apply.ts:197-223`.
- `src/guard/rollback/store.ts:147` (claim de 60 s).

**Problema:**
- `withPostgresApply` no fija `lock_timeout` ni `statement_timeout`.
- Cuando el presupuesto vence, el ROLLBACK queda encolado detrás de la consulta bloqueada.
- En el camino de escritura, el presupuesto de 15 s también cuenta la espera de conexión del pool (tamaño 4). La transacción puede confirmar después de haber respondido `execution_failed` y haber marcado el rollback como `not_applied`.

**Repro (apply):**
1. Otra sesión hace `LOCK TABLE items IN SHARE MODE` durante 25 s.
2. El apply devuelve 500 hacia los 25 s.
3. `qty` sí quedó restaurado y confirmado.
4. El registro se queda con `applied_at = NULL`.

**Arreglo:**
- `SET LOCAL lock_timeout` y `statement_timeout`.
- Tomar la conexión antes de que empiece el presupuesto.
- Si vence el tiempo, cancelar el backend (`pg_cancel_backend`) y volver a sondear la post-imagen antes de informar.

### M5 · Actor y tenant se cablean distinto en REST, MCP HTTP y MCP stdio · CONFIRMADO [SRV-8]

**Dónde:** `src/server.ts:120-125` frente a `182`; `src/mcp.ts:131-133`, `140`, `143`.

**Problema:**
- `/mcp` ignora `x-claix-actor-id`, así que con `scope: actor` todo se deniega con `missing_actor`.
- En stdio, el tool de Guard no recibe tenant: se ignoran `CLAIX_TENANT_CONF` y `CLAIX_TENANT_VARS`, aunque el mensaje de error de `mcp.ts:140` pide configurarlas.
- En MCP HTTP, Retrieve recurre al `CLAIX_TENANT_*` del proceso cuando la petición no trae cabeceras.

**Arreglo:**
- Pasar el actor a `handleMcpBody`.
- Usar `tenantFromStdioEnv()` en el tool de Guard en modo stdio.
- Usar el entorno como respaldo solo en stdio.

### M6 · El tenant es opcional en cada petición y lo elige quien llama · CONFIRMADO [SRV-9, GUARD-14, GUARD-17]

**Dónde:** `src/guard/tenant.ts:28-39`; `src/guard/check.ts:228-236`.

**Problema:**
- Sin cabeceras, el scope es `null` y no se comprueba ningún tenant, aunque exista `tenant.yaml`.
- `x-claix-tenant-conf` puede ser cualquier documento que escriba quien llama.
- El actor y el tenant son los que el llamante declare, y la clave de la ventana de `recent_actions` usa el JSON bruto: variables extra o el orden de las claves bastan para abrir una ventana nueva.

**Arreglo:**
- Añadir un modo `required`: con `tenant.yaml` o `require_tenant: true`, denegar con `missing_tenant`.
- Prohibir `tenant-conf` cuando exista una plantilla.
- Calcular la clave de ventana sobre el scope canónico y rechazar variables desconocidas.
- Ligar tenant y actor a la API key, o documentar que deben venir de un proxy de confianza.

### M7 · La comparación de tenant usa la colación de la columna y conversiones implícitas · CONFIRMADO [GUARD-15]

**Dónde:** `src/guard/tenant.ts:92-109`.

**Repro:** en MySQL, un scope `acme` puede actualizar una fila con tenant `ACME`.

**Arreglo:** reutilizar `exactText` y literales tipados, como ya hace `compile.ts`.

### M8 · TRUNCATE se permite con un artefacto `schema_lossy` que no restaura nada · CONFIRMADO [RB-5]

**Dónde:** `src/guard/rollback/prepare.ts:64-80`; `src/guard/rollback/ddl.ts:680` y `778-788`.

**Repro:**
- Con `max_rows: 10`, un DELETE de 1.000 filas se deniega con `rollback_row_limit`.
- `TRUNCATE public.big` se permite, con `ready` y `rows: 0`.
- Lo mismo ocurre sin PK.

**Arreglo:** denegar `schema_lossy` salvo que el guard lo permita explícitamente (`allow_lossy: true`), e indicar la pérdida en la respuesta.

### M9 · El webhook de rollback sigue redirecciones · CONFIRMADO [SRV-14, RB-7]

**Dónde:** `src/guard/rollback/webhook.ts:157-170`: `fetch` usa `redirect: "follow"` por defecto.

**Repro:**
1. Un 307 redirige a `http://127.0.0.2:Y/exfil`, que `parseRollbackWebhookUrl` rechaza.
2. La entrega devuelve `{ok:true}`.
3. El destino recibe el cuerpo firmado con `rollback_sql`, que lleva datos personales de la pre-imagen.

**Arreglo:** `redirect: "manual"` y tratar cualquier 3xx como un fallo de entrega.

### M10 · SQL Server: `IDENTITY_INSERT` se fija en un batch dinámico separado del INSERT · SOSPECHADO (alta confianza) [RB-8]

**Dónde:** `src/guard/rollback/sqlserver.ts:871` y `874`.

**Problema:** un `SET` dentro de `sp_executesql` se revierte al volver, así que el INSERT ve `IDENTITY_INSERT OFF`. El DELETE-rollback de tablas con identity fallaría siempre con el error 544 (falla de forma segura, pero el rollback nunca se puede aplicar).

**Arreglo:** poner el `SET` y el INSERT en el mismo `sp_executesql` y añadir un test e2e con SQL Server.

### M11 · `REPLACE` se salta la comprobación de cascadas · CONFIRMADO [GUARD-12]

**Dónde:** `src/guard/check.ts:576-586`. Los upserts tampoco comprueban `ON UPDATE CASCADE`.

**Repro:**
- `DELETE FROM parent` se deniega con `untracked_fk_cascade`.
- `REPLACE INTO parent (id,name) VALUES (1,'p1b')` se permite y borra todos los hijos.

**Arreglo:** para los efectos laterales, tratar `REPLACE` como delete + insert y el upsert con conflicto como update.

### M12 · En modo allowlist, una condición de aprobación que no se puede evaluar se salta la aprobación · CONFIRMADO [GUARD-13]

**Dónde:** `src/guard/check.ts:722-730` (`!allowlist &&`) y `866`.

**Repro:**
- `amount` tiene `DEFAULT 5000` y hay aprobación cuando `new.amount > 1000`.
- `INSERT (id, owner)` se permite sin aprobación.
- Con `amount = 5000` explícito sí pide aprobación.

**Arreglo:** que un valor desconocido u omitido exija aprobación en ambos modos.

### M13 · MySQL: los escapes con barra invertida se decodifican mal · CONFIRMADO [GUARD-16, MYSQL-RB-10]

**Dónde:** `src/guard/mysql.ts:196-200` (`\X` pasa a `X`); lo usa `src/guard/rollback/mysql.ts:422`.

**Problema:** MySQL convierte `\n` en un salto de línea y deja la barra en `\%` y `\_`.

**Repro:**
- Regla `new.status in ('open')`. `VALUES (1, 'ope\n')` se permite y se ejecuta, y MySQL guarda `ope` seguido de un salto de línea.
- En rollback, `'a\nb'` y `'50\%'` dan falso drift.

**Arreglo:** implementar la tabla de escapes de MySQL (`\0 \b \n \r \t \Z`; `\%` y `\_` conservan la barra), o denegar `\` en los literales.

### M14 · Con `execute_on_allow`, los upserts siempre fallan la comprobación de filas · CONFIRMADO [MYSQL-RB-8, GUARD-21]

**Dónde:** `src/guard/execute.ts:117-128` y `150-151`, frente a `src/guard/check.ts:689-739`.

**Problema:**
- MySQL devuelve 2 filas afectadas por cada fila actualizada o reemplazada, así que un upsert por PK siempre se deshace con `execution_row_count_mismatch`.
- En SQLite, el recuento de `REPLACE` no incluye las filas borradas, que es lo que dejó pasar C5.

**Arreglo:** derivar el recuento esperado de la captura (insert ×1, update ×2, sin cambios ×1 con `FOUND_ROWS`), o comprobar la post-imagen en lugar del recuento.

### M15 · Verify hace full scan: el predicado de PK no usa el índice · CONFIRMADO [MYSQL-RB-7, RB-16]

**Dónde:**
- `src/guard/rollback/verify.ts:63` (MySQL: `CAST(pk AS DECIMAL(20,0)) = ...`).
- `src/guard/rollback/verify.ts:53` (PostgreSQL: `encode(convert_to(pk::text))`).
- `src/guard/rollback/verify.ts:101` (SQL Server: sin `DATALENGTH`, así que `0x01` y `0x0100` comparan igual; falla de forma segura).

**Evidencia:** con 1M de filas, MySQL tarda 127 ms por fila y MariaDB 142 ms, frente a 2 ms con la forma indexable. Con 500 filas se supera el presupuesto de 25 s.

**Arreglo:** usar `` `pk` = CAST(? AS DECIMAL(20,0)) ``, como ya hace el emisor en `rollback/mysql.ts:540`; en PostgreSQL, `pk = $1::type`.

### M16 · El preflight de SQLite no tiene límite de tiempo y bloquea todo el servidor · CONFIRMADO [GUARD-18]

**Dónde:** `src/guard/session.ts:579-580`; `src/db/target.ts:200-209`. `node:sqlite` es síncrono.

**Repro:** un `DELETE … WHERE id IN (SELECT a.id FROM items a, items b, items c WHERE …)` sobre 2.000 filas sigue sin volver a los 45 s, con el proceso bloqueado.

**Arreglo:** ejecutar el preflight de SQLite en un worker con timeout o interrupción.

### M17 · Los esquemas de entrada de MCP no encajan con los clientes ni con los handlers · CONFIRMADO [SRV-10]

**Dónde:** `src/mcp.ts:40-51`, `47`, `63`.

**Problema:**
- `params` es `type: array` sin `items`. Los clientes compatibles con OpenAI lo rechazan, así que `claix_guard_check` puede no cargar.
- `questions.items` solo admite strings, y el `format` de nivel superior se ignora (`retrieve/handler.ts:69-72`): `questions` con un agente razonado siempre devuelve `missing_format`.
- El handler acepta `explain`, pero `additionalProperties:false` lo bloquea.

Los nombres de los tools sí cumplen `^[a-zA-Z0-9_-]{1,64}$`.

**Arreglo:**
- Añadir `items: {}` a `params`.
- Admitir objetos `{question, format}` en `questions`, o aplicar el `format` de nivel superior.
- Añadir `explain` al esquema.

---

## BAJOS

| ID | Hallazgo | Dónde | Arreglo |
|---|---|---|---|
| L1 [SRV-11] | Editar un guard `.yml`/`.json` crea un `.yaml` duplicado y el siguiente arranque falla con `ConfigError`. | `author/handler.ts:270`, `config/files.ts:32-35` | Escribir de vuelta en `existing.file`. |
| L2 [SRV-12] | Version check: una URL inválida tumba `serve`/`mcp` porque el `new URL()` queda fuera del catch. La telemetría es opt-out y envía `install id` y `ci` sin documentarlo. `latest` se imprime sin sanear. | `telemetry/version-check.ts:66,102`, `cli.ts:328,404-407` | try/catch completo, documentar los campos y quitar caracteres de control. |
| L3 [SRV-13] | Pasan variantes de las IP de metadatos: `::169.254.169.254`, `64:ff9b::169.254.169.254`, `100.100.100.200`, `168.63.129.16`, `192.0.0.192`. | `db/net.ts:197-212` | Desenvolver IPv4-compatible y NAT64 y añadir las IP de cada proveedor. |
| L4 [SRV-16] | El apagado no es ordenado: no se hace `end()` de los pools y hay `exit` forzado a los 5 s con escrituras en curso. stdio no maneja SIGTERM. | `cli.ts:349-355`, `db/target.ts:224,256` | Esperar las peticiones en curso, cerrar los pools y salir. |
| L5 [SRV-17] | Docs desfasadas. `.env.example:16` dice "never runs the writes it checks", falso con `execute_on_allow`/`allow_apply`. `README.md:114` y `CHANGELOG.md:8` citan `executeGuardedWrite`, que no existe. "What leaves your network" omite el envío a la IA de `/guards/author` y `/data-map`. `server.json` no menciona MariaDB, `CLAIX_DB_PORT`, `*_FILE`, `USER_LLM_*` ni `CLAIX_TENANT_*`. | varios | Corregir. |
| L6 [SRV-18] | Docker: con `CLAIX_BIND=0.0.0.0` se acepta `quickstart-key-change-me`. La imagen base no está fijada por digest. El tenant en bruto (datos personales) va a `traces.jsonl`, al índice y al webhook. | `Dockerfile`, `env.ts:205`, `guard/tenant.ts:28-34`, `handler.ts:379` | Rechazar claves conocidas fuera de loopback, fijar el digest y hashear el tenant. |
| L7 [MYSQL-RB-13] | Un rollback de 0 filas no se puede aplicar (500 en vez de no-op). | `rollback/mysql.ts:742-747`, `apply.ts:56` | Tratarlo como aplicado con 0 filas. |
| L8 [MYSQL-RB-12] | Las columnas `DECIMAL(p,p)` bloquean las escrituras (la parte entera `"0"` no cabe en `p-s=0`). | `rollback/mysql.ts:335` | Permitir `"0"` cuando `p == s`. |
| L9 [RB-11] | El apply ignora `expires_at` y el estado `not_applied`. | `rollback/apply.ts:152-167`, `store.ts:592` | Rechazar ambos. |
| L10 [RB-13] | La integridad del store depende de un índice escribible: `relativePath` no se valida contra la raíz, el sha256 está junto a los datos y `probes_json` no tiene hash. | `rollback/store.ts:496-508` | Comprobar la ruta y firmar con HMAC usando una clave externa. |
| L11 [RB-14] | `chmodSync` no hace nada en Windows (datos personales con los ACL heredados), no se hace fsync del directorio tras el rename y quedan ficheros temporales cuando hay error. | `rollback/store.ts:106-129` | Corregir. |
| L12 [RB-15] | `verifyRollbackWebhook` no tiene tolerancia de timestamp, así que permite replay. | `rollback/webhook.ts:88-97` | Ventana de unos 5 min y deduplicar por `idempotency-key`. |
| L13 [RB-9] | En PG, la captura no fija `DateStyle`/`IntervalStyle` pero el script sí: con un `interval` no nulo, el script falla y verify da ready. | `emit-sql.ts:14-18`, `session.ts:586-592` | Mismos ajustes en captura y verify. |
| L14 [GUARD-20] | En SQLite, `LIKE` no respeta `case_insensitive: false`. | `compile.ts:269-272` | Usar `GLOB` o `instr`. |
| L15 [GUARD-19] | SOSPECHADO: en SQL Server, `exactText` puede no casar nunca (CHAR con relleno, columnas de subconsultas sin cast a `nvarchar`). | `compile.ts:140-145, 222-227` | Test e2e en SQL Server. |
| L16 [GUARD-22] | Comprobación de drift de la aprobación débil: `pksHash` es `null` sin PK o con cap, y se acepta aunque ahora se dispare otra regla. | `approval.ts:63`, `handler.ts:192-207` | Ligar la aprobación a los IDs de regla y denegar si `pksHash` es `null`. |
| L17 [GUARD-23] | SOSPECHADO: las sentencias estructurales asumen el esquema configurado. La caché de efectos laterales (5 s) no incluye el target en la clave. `CREATE RULE` de PG no cuenta como efecto lateral. | `check.ts:340-351`, `side-effects.ts` | Corregir. |
| L18 [GUARD-24] | El store en memoria de `recent_actions` olvida eventos al pasar de 50.000, y tras reiniciar solo recarga el final de `traces.jsonl`. `mysql.ts:1504-1507` reescribe con regex sobre el SQL generado. | `action-window.ts:68-72` | Store persistente. |
| L19 [PARSE-3] | El anidamiento profundo (unos 1.000 paréntesis) desborda la pila. Falla de forma segura, pero el motivo que se devuelve es engañoso. | `guard/mysql.ts` | Contador de profundidad y `parse_error` a partir de unos 200. |
| L20 | **Tests e2e no idempotentes:** el suite de escritura borra la orden 4, cambia la orden 2 y deja permisos de escritura a `claix_agent`. Si después se ejecuta el suite de solo lectura, falla hasta volver a sembrar. **CI no ejecuta `test/e2e-execute.test.ts`**, así que `execute_on_allow` y apply nunca se prueban en CI con motores reales. | `.github/workflows/ci.yml:91`, `test/e2e-execute.test.ts` | Que cada test cree sus filas y las limpie (o use una transacción o un esquema temporal), y añadir un job de CI con `CLAIX_E2E_WRITE=1` en PG, MySQL y MariaDB, incluyendo el `GRANT` y el reseed. |
| L21 | Hay un fichero sin trackear en el repo: `scripts/_fix-rollback-imports.mjs` (12 dic). | raíz | Borrarlo o versionarlo. |

---

## Comprobado y correcto

Estas partes se revisaron y no hay que tocarlas.

**API y autenticación:**
- La API key se compara en tiempo constante (sha256 de ambos valores y `timingSafeEqual`).
- Todas las rutas salvo `/health` exigen la key, también OPTIONS.
- No hay CORS permisivo.

**Aplicación de `allow_apply`:**
- Se respeta en REST (403 `rollback_apply_disabled`) y en MCP (el tool se oculta y se devuelve 403).
- El `--yes` de la CLI está documentado.

**Entradas inválidas y configuración:**
- JSON inválido y cabeceras malformadas devuelven 400 limpios, sin stack traces, y los códigos son coherentes entre REST y MCP.
- YAML: no hay tipos personalizados, `__proto__` se rechaza por zod, hay límite de alias y 1 MB por fichero.
- Variables de entorno: los valores inválidos fallan al arrancar, y `CLAIX_GUARD_UNMATCHED` se fuerza a `deny`.

**Red y despliegue:**
- SSRF al conectar a la BD: se comprueba cada registro DNS y se conecta a la IP resuelta, lo que evita el DNS rebinding.
- Dockerfile: usuario no root, HEALTHCHECK, multi-stage, sin secretos, y `.env` excluido.
- `.env` no está en git.

**Parsers de Guard:**
- MySQL deniega multi-statement, comentarios ejecutables (`/*!`, `/*!50000`, `/*M!`), `--` sin espacio, literales con prefijo (`0x`, `X''`, `b''`, `_utf8''`, `N''`) y multi-tabla.
- PG usa el parser real de Postgres: el CTE con escritura se deniega y los strings con `$$` se interpretan bien.
- SQL Server deniega `GO`, nombres de 3 y 4 partes, `OUTPUT INTO`, `SELECT INTO` y `xp_cmdshell`.
- SQLite deniega `ATTACH`/`PRAGMA`.
- Los fallos de parseo y las excepciones acaban en deny.

**Reglas y política:**
- Las reglas allow deniegan los valores desconocidos.
- Sin guards se deniega todo.
- Las vistas y las tablas foráneas se deniegan.

**Aprobaciones:** son de un solo uso vía `take()` (atómico en un proceso), y el hash cubre el SQL y los parámetros.

**`execute_on_allow`:**
- Solo DML.
- Un fallo de captura, de guardado del rollback o del webhook `push_only` deniega antes de escribir.
- Si no coincide el recuento de filas, se hace ROLLBACK en los 4 motores.

**Rollback:**
- Identificadores entrecomillados y validados, y valores solo en hex.
- CAS con `<=>` y `BINARY` (independiente de la colación).
- Se rechazan los tipos con pérdida (JSON en MySQL, BLOB, BIT, ENUM, SET, FLOAT/DOUBLE, columnas generadas).
- Se deniegan las actualizaciones de PK y las tablas sin PK.
- El doble apply está protegido por el claim atómico, el CAS y la unicidad de la PK.
- PG: `LOCK TABLE`, CAS y `GET DIAGNOSTICS`.
- SQL Server: `TABLOCKX, HOLDLOCK` con `XACT_ABORT`.
- SQLite: `BEGIN IMMEDIATE`.

**Retrieve:** los validadores de PG/SQLite y de SQL Server sí coinciden con su BD.

---

## Exposición en Claix Cloud

Claix Cloud (`frontend-claix/supabase/functions/guard-check`) es un port de este código. Esta sección es para el equipo de Cloud, no para el agente de Core.

**Ya arreglado en Cloud** (puede usarse como referencia):
- H4: CAST de TIMESTAMP.
- C7: fsp.
- H5: normalización de DECIMAL y DATETIME.
- El `time_zone` de H7 (sesión de apply y script).
- H6: Cloud rechaza las columnas `on update`.

**Probablemente afectado (mismo patrón de código; hay que verificarlo y arreglarlo en Cloud):**
- **C4 (comillas dobles):** el perfil MySQL de Cloud también tiene `doubleQuoteIdent: true`, y sus sesiones no fijan `ANSI_QUOTES`.
  - El comentario de cabecera de `guard-check/mysql.ts` dice que las comillas dobles y los escapes con barra se rechazan, pero el código no lo hace.
  - Arreglo: hacer que el código cumpla lo que dice la cabecera.
- **M13 (barra invertida):** el lexer de Cloud decodifica `\x` como escape, mientras que sus sesiones de preflight (`target.ts:342`) y de escritura (`target.ts:917`) fijan `NO_BACKSLASH_ESCAPES`.
  - Al fijar ese modo, la divergencia está garantizada (en Core depende del `sql_mode` del servidor).
  - Arreglo: rechazar `\` dentro de los strings.
- **C3 (LIMIT):** `guard-check/check.ts:735,779` usa el mismo `counted = min(row_count, cap)`.
- **M10 (`IDENTITY_INSERT`):** `rollback/sqlserver.ts:837,871,874` usa el mismo `sp_executesql` separado.
- **H3 (apply MySQL sin comprobaciones):** el `mysqlCasStatements` de Cloud también ejecuta solo el DML (más los `SET`).
- **M14 (recuento de upserts).**

**Revisar en Cloud:**
- C1: el flujo de aprobación de Cloud pasa por botones de Slack, pero hay que confirmar que `decision_id` no se puede canjear sin una aprobación registrada.
- C5, C6, H8, H9.
