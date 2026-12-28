# Plan de acción: DDL en `execute_on_allow` y rollback de un clic

Estado de partida verificado en Claix Core 0.4.2. Este documento no cambia el comportamiento. La ejecución empieza solo cuando se pida el paso concreto.

## Corte actual

| Camino | DML | DDL / estructurales |
| --- | --- | --- |
| Guard `/check-sql` | Sí | Sí. Sin permiso: deny |
| Captura de rollback | Cinco motores | Solo PostgreSQL, y solo CREATE TABLE/INDEX/VIEW, DROP … RESTRICT, ALTER/RENAME y TRUNCATE |
| `execute_on_allow` | Sí. CAS por PK + `state_witness` | No. El YAML ni siquiera carga (`execute_on_allow_unsupported_operation`) |
| Apply de un clic | Sí, con probes y `scope: rows` | No. `rollback_apply_unsupported_scope` |

Anclas:

- `src/config/guards.ts` y `src/guard/validate.ts` rechazan `execute_on_allow` fuera de insert/update/delete.
- `src/guard/execute.ts` `executeOnAllowFor` devuelve false si la operación no es DML. Un DROP permitido sigue en `executed: false`.
- `src/guard/rollback/prepare.ts` y `src/guard/rollback/ddl.ts` capturan el inverso estructural solo en PostgreSQL, sin parámetros, como un `DO` plpgsql de revisión humana.
- `src/guard/rollback/apply.ts` exige probes de filas, operación no estructural y `scope: rows`.
- `src/doctor/engine.ts` emite `role_can_ddl` con severidad `warn` y el texto «Guard never needs DDL». En `--strict` un warn sale con código 2.
- `.cursor/rules/claix-security.mdc` obliga a rechazar la ejecución de DDL. Ese invariante se mantiene hasta el Paso 4. El Paso 4 lo reescribe: DDL gestionado solo por `ddl_dsn` o, en local, por el único DSN, y solo para el subconjunto permitido.

`rename` no es una `operation`. Hoy es la acción `rename` de un guard `alter`. El plan no añade una operación nueva.

`allow_lossy` ya existe y acepta un inverso `schema_lossy`. `allow_lossy_rollback` será el nombre del camino gestionado. Los dos deben significar lo mismo; si el YAML pone los dos y no coinciden, la carga falla.

## Invariantes que no se mueven

- Check-only (`executed: false`) sigue siendo el default.
- Preflight, verify, doctor, introspect y policy-test siguen en sesión READ ONLY, timeout ≤ 5 s, y sueltan la conexión en `finally`.
- Sin LLM ni red dentro de Retrieve, Guard, Rollback, doctor, introspect o policy-test.
- Fail-closed: AST ambiguo, catálogo no resuelto o testigo que no cuadra es deny, no un fallback permisivo.
- Secretos fuera de errores, `--json` y logs. `traces.jsonl` no guarda SQL ni filas.
- `src/doctor/`, `src/introspect/` y `src/policy-test/` siguen sin imports de `node:*` ni del filesystem.

## Paso 1. Configuración, `ddl_dsn`, políticas vivas y doctor

Abre el esquema y los límites. No abre una transacción de escritura ni ejecuta DDL.

### YAML

En `src/config/guards.ts` y `src/guard/validate.ts`:

- `execute_on_allow: true` vale en `insert`, `update`, `delete` y en `create`, `alter`, `drop`, `truncate`.
- Sigue inválido en `grant_revoke`, `rls_policy`, `routine` y `merge_replace` (`execute_on_allow_unsupported_operation`).
- `allow_lossy_rollback?: boolean`, default `false`. En guards de esquema debe coincidir con `allow_lossy` si ambos están puestos. En DML se rechaza.
- `lock_timeout_ms?: number`, default `3000`, rango 100–60000. Se guarda. El Paso 4 es el que lo aplica al motor.
- `executeOnAllowFor` no cambia. Aunque el YAML cargue, el runtime sigue sin ejecutar DDL.

### `ddl_dsn`

- Variable `CLAIX_DDL_DSN`, opcional, en `src/env.ts`.
- Si no está, Retrieve, Guard y el futuro DDL usan el DSN de `CLAIX_DB_*`. Es el modo local de Cursor o Claude Code.
- Si está, Retrieve y DML usan el DSN principal. Solo el DDL aprobado del Paso 4 usará `ddl_dsn`.
- Mismo motor que el DSN principal. Un DSN inválido impide arrancar y el mensaje no incluye la contraseña.
- `CoreContext` guarda el segundo target. El Paso 1 no lo usa para escribir.

### Denylist

Función pura, sin tocar la base. Código `ddl_forbidden_statement` cuando un guard con `execute_on_allow` cubriría la sentencia:

- `ALTER SYSTEM`
- `CREATE` / `ALTER` / `DROP DATABASE`
- `TABLESPACE`
- `CREATE` / `ALTER` / `DROP ROLE` o `USER`
- extensiones, y funciones `LANGUAGE C`, `internal`, `plpythonu`, `plpython3u`, `plperlu`, `pltclu`
- `CONCURRENTLY` y `VACUUM`

El check-only de esas formas puede seguir existiendo. La denylist cierra el camino que más adelante ejecutaría.

### Políticas vivas

Antes de permitir un `DROP` o `RENAME` de tabla o columna en un guard gestionado, comprobar en memoria si el identificador sigue usado por:

- una columna expuesta en Retrieve
- otro Guard activo
- una `tenant_column`
- una fila de `pg_policies` (PostgreSQL)

Código `ddl_breaks_active_security_policy`. Si el nombre de columna no se puede leer, o en PostgreSQL no se puede leer `pg_policies`, deny `ddl_policy_unverified`.

### Doctor

- Un solo DSN y hay guards DDL con `execute_on_allow: true`: `role_can_ddl` pasa de `warn` a `info` y recomienda `CLAIX_DDL_DSN` para producción. Sin ese flag, el warn actual se queda.
- Dos DSN, motor con roles: error si el DSN del agente tiene DDL, y error si `ddl_dsn` no tiene DDL.
- SQLite no tiene roles. El doctor lo dice como `info` y no exige el par de privilegios.

### Verificación del Paso 1

- Carga YAML: `create` / `alter` / `drop` / `truncate` con `execute_on_allow: true` cargan; `grant_revoke` no.
- `allow_lossy` y `allow_lossy_rollback` en desacuerdo no cargan. `lock_timeout_ms` fuera de rango no carga.
- `ddlForbiddenStatement` niega `ALTER SYSTEM`, `DROP ROLE` y `CREATE INDEX CONCURRENTLY`, y deja pasar `ALTER TABLE … ADD COLUMN` y `CREATE INDEX` sin `CONCURRENTLY`.
- `policyBreak` niega borrar o renombrar una columna usada por Retrieve, un Guard, el tenant o RLS, y deja pasar una columna que nadie nombra.
- `runDoctor` en modo 1-DSN y 2-DSN cubre el info y los dos errores de privilegio.
- `npm run typecheck` y los tests de config, fence y doctor. `executeOnAllowFor` sigue en false para DDL.

## Paso 2. CatalogWitness y `dry_run` en los cinco motores

Equivalente de esquema al `state_witness` de filas. Sigue sin ejecutar el DDL.

### Testigo

Hash `sha256:…` canónico del objeto y de sus dependencias directas: existencia, columnas (tipo, nulabilidad, default), PK, índices, FKs de entrada y salida, definición de vista y políticas RLS.

| Motor | Fuente |
| --- | --- |
| PostgreSQL | `pg_class`, `pg_attribute`, `pg_constraint`, `pg_index`, `pg_policies`, `pg_get_viewdef` |
| SQLite | `sqlite_schema`, `PRAGMA table_xinfo`, `index_list`, `index_info`, `foreign_key_list`. SQLite 3.35+, el que trae Node |
| MySQL / MariaDB | `SHOW CREATE TABLE` / `SHOW CREATE VIEW` e `information_schema` (`COLUMNS`, `STATISTICS`, `REFERENTIAL_CONSTRAINTS`) |
| SQL Server | `sys.tables`, `sys.columns`, `sys.indexes`, `sys.foreign_keys`, `sys.sql_modules`, `sys.default_constraints` |

El orden de las claves del hash es fijo. Un cambio de columna, índice, FK, default o policy cambia el hash. El mismo catálogo produce el mismo hash.

### Anti-TOCTOU

- `dry_run` y `needs_approval` devuelven el testigo.
- Un check posterior con `expected_witness` o el `decision_id` aprobado compara el testigo vivo.
- Si no cuadra: `schema_state_drift`. No hay escritura.

### `dry_run` sin commit implícito

- PostgreSQL, SQL Server y SQLite pueden validar dentro de una transacción que se aborta.
- MySQL y MariaDB no ejecutan el `ALTER` ni el `DROP` en el preflight. Allí un DDL dentro de `BEGIN` hace `IMPLICIT COMMIT`. El dry-run es AST + `information_schema` solamente.

### Verificación del Paso 2

- El hash es estable si el catálogo no cambia, y cambia si se altera una columna fuera de Claix entre preview y check (`schema_state_drift`).
- En MySQL o MariaDB, un `dry_run` de `DROP TABLE` o `ALTER TABLE` deja el esquema igual. Se comprueba con `SHOW CREATE` antes y después.

## Paso 3. Inversos tipados y fidelidad

Sustituye el `DO` plpgsql manual, como artefacto que una máquina puede verificar, en los cinco dialectos. Sigue sin aplicar el inverso.

### Artefacto

En el `.sql.gz` y en `index.sqlite`, protegido por el MAC:

- `pre_catalog_witness`
- SQL inverso parametrizado por dialecto
- `rollback_fidelity`: `full` | `schema_only`
- sondas `CatalogProbe[]`

### Inversos

- `CREATE TABLE` / `INDEX` / `VIEW` → `DROP`. El apply futuro exige 0 filas en la tabla nueva, salvo `allow_lossy_rollback`.
- `ALTER TABLE` (ADD/DROP/RENAME COLUMN, tipo, default y nulabilidad compatibles, ADD/DROP CONSTRAINT, RENAME TABLE) → reconstrucción desde la instantánea previa. En SQL Server se recrea o se suelta el `DEFAULT` constraint. En SQLite, una variante que el motor solo puede hacer recreando la tabla cierra con `rollback_unsupported_ddl`.
- `DROP TABLE` / `DROP COLUMN` / `TRUNCATE` → captura con `max_capture_bytes`:
  - cabe: DDL + lotes de filas, `rollback_fidelity: full`
  - no cabe y `allow_lossy_rollback: true`: solo estructura, `schema_only`
  - no cabe y el flag es false: deny `rollback_lossy_not_allowed` antes de tocar la tabla

### Verificación del Paso 3

- Los tres caminos de `DROP TABLE` y `DROP COLUMN` en los cinco motores: tabla pequeña `full`, tabla por encima del tope `schema_only`, y bloqueo con `allow_lossy_rollback: false`.
- Cambiar `rollback_fidelity` en `index.sqlite` rompe el MAC.

## Paso 4. Ejecución gestionada

Aquí se conecta `src/guard/execute.ts` y `src/guard/handler.ts`, y se actualiza `.cursor/rules/claix-security.mdc`. Hasta este paso el runtime no ejecuta DDL.

### Secuencia

1. Denylist y políticas vivas del Paso 1.
2. Comparar `CatalogWitness`.
3. Capturar preimagen de esquema y, si cabe, de filas. Persistir el artefacto antes del DDL.
4. Aplicar `lock_timeout_ms` y ejecutar una sola sentencia.
5. Leer `post_catalog_witness` y marcar `preimage_verified: true`.
6. Invalidar `CatalogCache` de las tablas y vistas tocadas antes de responder, para que el siguiente Retrieve o DML vea las columnas nuevas.

Si el testigo, el conteo o el commit no cuadran: `ROLLBACK` donde el motor lo permita, artefacto `not_applied`.

### Timeout de metadatos

| Motor | Ajuste |
| --- | --- |
| PostgreSQL | `SET LOCAL lock_timeout = '<N>ms'` dentro de `BEGIN` … `COMMIT` |
| SQL Server | `SET LOCK_TIMEOUT <N>` dentro de `BEGIN TRAN` … `COMMIT` |
| SQLite | `PRAGMA busy_timeout = <N>` con `BEGIN IMMEDIATE` |
| MySQL / MariaDB | `SET SESSION lock_wait_timeout = <ceil(N/1000)>` y restaurar el valor previo en `finally`. Es el wait de metadata locks, no `innodb_lock_wait_timeout` |

La expiración se responde como `ddl_lock_timeout`.

### Conexión

- Con `CLAIX_DDL_DSN`, el DDL sale solo por ese target.
- Sin él, sale por el único DSN. Es el modo local.
- El rol de Retrieve y de DML no recibe privilegios DDL cuando hay dos DSN.

### Verificación del Paso 4

- Otra conexión deja `orders` bloqueada. `ALTER TABLE orders` con `lock_timeout_ms: 400` termina en `ddl_lock_timeout` y no cuelga lecturas paralelas.
- `ALTER TABLE … ADD COLUMN` y, a continuación, `INSERT` + Retrieve de esa columna, sin reiniciar el proceso.

## Paso 5. Apply de un clic, task undo mixto y red-team

### Verify y apply

`POST /rollback/:id/verify` y `/apply` aceptan el artefacto sellado en el Paso 4.

- Verify, en READ ONLY, comprueba que el catálogo vivo sigue en `post_catalog_witness`. Si una tabla o columna creada ya tiene filas, responde `rollback_schema_data_present` y exige `allow_lossy`.
- Apply ejecuta el inverso con el mismo `lock_timeout`, comprueba la vuelta a `pre_catalog_witness` e invalida `CatalogCache`.
- Siguen haciendo falta `allow_apply: true`, el claim atómico del estado, y la verificación de drift inmediatamente antes de escribir.

### Task undo mixto

Un `task_id` puede mezclar DML y DDL. El orden de undo es `N → 1`.

- PostgreSQL, SQL Server y SQLite: una sola transacción. En SQLite, `PRAGMA foreign_key_check` al cerrar.
- MySQL y MariaDB: cada DDL hace `IMPLICIT COMMIT`, así que no hay una transacción que los envuelva. `applyTask` pre-valida todas las sondas y luego corre una saga con checkpoint por paso en `index.sqlite`. Si se corta, la respuesta dice hasta qué `task_seq` llegó y el reintento sigue desde ahí.

### Red-team y latencia

- Vectores DDL en `claix test --red-team`: denylist, columna de Retrieve, testigo movido, `dry_run` de MySQL que no muta, y apply de un DDL no sellado.
- `npm run bench` para confirmar que Retrieve y el DML habitual siguen en el orden de ~3 ms y ~15–26 ms. El camino DDL no se mete en el camino caliente de filas.

### Verificación del Paso 5

- Sesión mixta de cuatro pasos (DDL + DML) cuyo `applyTask` deja catálogo y filas como al inicio.
- `DROP TABLE` pequeño restaura esquema y filas. `DROP TABLE` grande con `allow_lossy_rollback` restaura solo el esquema.
- Suite con los motores disponibles, `npm run typecheck`, `npm test`, `npm run build` y `npm pack --dry-run`.

## Orden y fuera de alcance

Los pasos se hacen en orden. El Paso 1 no llama a `executeApprovedWrite` para DDL. El Paso 2 no persiste inversos. El Paso 3 no aplica. El Paso 4 no abre el apply de un clic. El Paso 5 no amplía la denylist.

Queda fuera de este plan: `GRANT` / `REVOKE`, policies RLS como sentencia ejecutada, rutinas, `MERGE`, extensiones, y cualquier DDL de clúster de la denylist.
