# SafeNotes E2EE — Backend

API REST en **FastAPI + SQLite** de una bóveda web para guardar credenciales y notas sensibles con **cifrado de extremo a extremo (E2EE)** y arquitectura **Zero-Knowledge**: el servidor guarda únicamente texto cifrado y no tiene forma de leerlo.

## Qué hace el backend

- **Cuentas:** registro, inicio de sesión, sesión actual (`/api/auth/me`) y cierre de sesión que invalida los tokens anteriores.
- **Notas cifradas:** crea, lista, lee, edita y borra notas. Cada nota es solo `ciphertext` + `iv` (AES-GCM de 256 bits, generado en el navegador). El backend valida que sean Base64 bien formado y de tamaño correcto, y no tiene columnas ni campos para texto legible.
- **Parámetros de derivación de clave:** entrega al navegador la sal pública y el número de iteraciones de PBKDF2 (600,000) para que derive la clave maestra localmente. La clave derivada **nunca** llega al servidor.
- **Vista de administrador:** estadísticas de uso y lista de cuentas con **solo metadatos** (ver más abajo).

## Cómo se mantiene el Zero-Knowledge

| Dato | Qué guarda el servidor |
|---|---|
| Título y cuerpo de la nota | Nada legible: viajan dentro de un único bloque cifrado (`ciphertext`) |
| Clave maestra | Nada: se deriva en el navegador con PBKDF2 y vive solo en RAM |
| Contraseña | Un hash Argon2id (la contraseña llega por HTTPS en el login para compararla, y no se guarda) |
| Sal de PBKDF2 | La sal pública de 16 bytes (`users.kdf_salt`); no es secreta |

Ni siquiera el administrador puede leer notas: las consultas de `/api/admin/*` **no seleccionan** `password_hash`, `kdf_salt` ni `ciphertext`.

## Controles de seguridad implementados

| Control | Cómo está implementado | Archivo |
|---|---|---|
| **Contraseñas con Argon2id** | `argon2-cffi` (`PasswordHasher`), sal propia por hash y re-hash automático si cambian los parámetros | `app/security.py` |
| **Cookies HttpOnly** | La sesión (JWT) viaja en la cookie `sn_session` con `HttpOnly`, `SameSite=Lax` y `Secure` configurable; JavaScript no puede leerla | `app/routers/auth.py` |
| **JWT seguro** | Algoritmo fijo (`HS256`, sin `alg=none`), claims obligatorios, expiración de 30 minutos y revocación con `token_version` al cerrar sesión | `app/security.py`, `app/deps.py` |
| **Protección CSRF** | Cabecera `X-CSRF-Token` obligatoria en POST/PUT/DELETE, comparada en tiempo constante contra el valor firmado dentro del JWT | `app/deps.py` |
| **Consultas parametrizadas** | Todo acceso a datos usa SQLAlchemy (`select(...).where(...)`); ninguna consulta concatena texto del usuario | `app/routers/*.py` |
| **Validación de campos** | Pydantic con listas blancas (regex), longitudes máximas y `extra="forbid"`; los errores no devuelven el valor enviado | `app/schemas.py`, `app/main.py` |
| **Prevención de IDOR** | Cada consulta de notas filtra por `owner_id` de la sesión; una nota ajena responde 404; los ids son UUID v4 | `app/routers/notes.py` |
| **RBAC (roles)** | Columna `users.role` (`user` / `admin`) y dependencia `require_admin`: sin sesión devuelve 401, usuario normal 403 y queda en el log de auditoría. El rol se lee de la base de datos en cada petición, no del token | `app/deps.py`, `app/routers/admin.py` |
| **Bloqueo de cuenta** | 5 intentos fallidos bloquean la cuenta 15 minutos (HTTP 423) | `app/routers/auth.py` |
| **Rate limiting** | Límites por IP en login, registro, notas y administración | `app/ratelimit.py` |
| **Anti-enumeración de usuarios** | Mismo mensaje de error y mismo tiempo de respuesta (hash falso) si el correo no existe | `app/routers/auth.py` |
| **Cabeceras, CSP y CORS** | CSP restrictiva, `X-Frame-Options`, `nosniff`, `Cache-Control: no-store` y CORS con orígenes explícitos (nunca `*`) | `app/main.py` |
| **Logs de auditoría** | El logger `safenotes.audit` registra altas, logins correctos y fallidos, bloqueos, accesos de administrador y accesos denegados. Nunca registra contraseñas | `app/routers/*.py`, `app/deps.py`, `app/bootstrap.py` |

## Rol de administrador (RBAC)

La cuenta admin se define con **variables de entorno**, sin contraseñas en el código:

| Variable | Uso |
|---|---|
| `ADMIN_EMAIL` | Correo que recibe `role = "admin"`. Se ignoran mayúsculas y espacios |
| `ADMIN_PASSWORD` | Contraseña inicial. Solo se usa para **crear** la cuenta si todavía no existe. Debe cumplir la política normal (12+ caracteres con mayúscula, minúscula, número y símbolo) |

Al arrancar, la aplicación: 1) crea las tablas, 2) agrega la columna `role` si la base viene de una versión anterior, 3) crea la cuenta admin con exactamente la misma lógica que `/api/auth/register` (Argon2id y sal de PBKDF2) o, si ya existe, se asegura de que su rol sea `admin`. Como el seed corre en cada arranque, si la base SQLite se reinicia en Render, la cuenta admin se recrea sola.

Además, si alguien se registra o inicia sesión con el correo de `ADMIN_EMAIL`, queda con rol `admin`.

**Endpoints de administración** (solo lectura, bajo `/api/admin`):

- `GET /api/admin/stats`: total de usuarios, total de notas cifradas, promedio de notas por usuario, usuarios nuevos en los últimos 7 días y registros por día (`?days=1..90`, por defecto 14).
- `GET /api/admin/users`: id, correo, rol, fecha de creación y cantidad de notas de cada cuenta (`?limit=` y `?offset=`).

## Limitaciones conocidas

- La contraseña llega al servidor al iniciar sesión (por HTTPS) para compararla con su hash. Lo que nunca llega es la clave maestra de cifrado.
- Si el usuario olvida su contraseña, sus notas no se pueden recuperar: es consecuencia directa del E2EE.
- El rate limiting vive en memoria: se reinicia con el servidor y no sirve entre varias instancias.
- En el plan gratuito de Render el disco es efímero: la base SQLite puede reiniciarse y las notas se perderían. Para producción real se usaría PostgreSQL o un disco persistente.
- Si defines `ADMIN_EMAIL` **sin** `ADMIN_PASSWORD`, quien registre primero ese correo recibirá el rol admin. Define siempre ambas variables.

## Contexto académico

Proyecto desarrollado para la materia de **Seguridad Informática** (Ingeniería en Tecnologías de la Información). Aplica de forma práctica principios de la guía OWASP Top 10: control de acceso (A01), fallas criptográficas (A02), inyección (A03), configuración segura (A05), fallas de autenticación (A07) y registro y monitoreo (A09).

## Tecnologías

Python · FastAPI · SQLAlchemy · Pydantic · SQLite · Argon2id (`argon2-cffi`) · PyJWT · Uvicorn.

## Créditos

Desarrollado por **[Tu Nombre Completo]**.

Licencia: MIT (ver el archivo `LICENSE`).
