# Keizo: seguridad web, análisis gratis y protección 24/7

**Página oficial: [keizo.onrender.com](https://keizo.onrender.com/)** · [Qué es Keizo](https://keizo.onrender.com/que-es-keizo) · [Precios](https://keizo.onrender.com/precios)

**Tu web, protegida.** Keizo analiza gratis la seguridad de cualquier web, y con su agente bloquea los ataques en tiempo real y los muestra en un panel.

El repositorio tiene dos productos:

| Carpeta | Qué es |
|---|---|
| [`app/`](app/) | La **plataforma web**: análisis de seguridad, cuentas, panel de protección y métricas. |
| [`agent/`](agent/) | El **agente** (`kaizo-agent`): se instala en la web del cliente y bloquea ataques. Funciona como middleware (FastAPI, Flask, Django) o como proxy delante de cualquier app. |

## Arquitectura

```
Visitante ──► kaizo-agent (en la web del cliente) ──► app del cliente
                   │  bloquea SQLi, XSS, RCE, robo de archivos, bots, fuerza bruta…
                   │  envía los ataques bloqueados (en lotes, en segundo plano)
                   ▼
            Plataforma Keizo (app/)  ──►  Panel del cliente: ataques en vivo, sello de confianza
                   │
                   └── Análisis gratis de cualquier web · Métricas del negocio (/admin)
```

```
app/
  main.py            crea la app (middleware, rutas, manejo de errores)
  config.py          configuración desde variables de entorno
  db.py · models.py  base de datos (SQLite en local, Postgres en producción)
  security.py        contraseñas (scrypt), sesiones y claves del agente (solo se guardan hashes)
  middleware.py      CSRF, cookie de visitante y cabeceras de seguridad (CSP estricta)
  web.py · deps.py   plantillas, límites anti-abuso, usuario actual
  routes/            public · account · dashboard · agent_api · admin
  services/          lógica de negocio: accounts · sites · protection · scans · metrics · verification
  scanner/           escáner de seguridad (red segura anti-SSRF, revisiones y puntuación)
  templates/ static/ interfaz estilo iOS, modo claro y oscuro
agent/src/kaizo_agent/
  engine.py          motor de decisión por puntaje de riesgo
  rules.py           reglas de detección (acotadas contra ReDoS)
  normalize.py       anti-evasión (doble codificación, entidades, Unicode, comentarios)
  limits.py          límite de peticiones, fuerza bruta, bloqueos temporales, IP real
  middleware/        ASGI y WSGI
  proxy.py           proxy inverso para proteger cualquier app
  reporter.py        envío al panel en segundo plano, con reintentos
  samples.py · cli.py  corpus de ataques y tráfico normal; `kaizo-agent selftest`
```

## Correrlo en tu computadora

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
copy .env.example .env          # y cambia ADMIN_PASSWORD
.\.venv\Scripts\python -m uvicorn app.main:app --reload
```

- Web: http://127.0.0.1:8000
- Métricas: http://127.0.0.1:8000/admin (usuario y clave del `.env`)

## Calidad

```powershell
.\.venv\Scripts\ruff check app tests agent      # estilo, errores probables y reglas de seguridad
.\.venv\Scripts\mypy app; .\.venv\Scripts\mypy agent/src   # tipos
.\.venv\Scripts\python -m pytest tests          # plataforma
cd agent; ..\.venv\Scripts\python -m pytest     # agente
.\.venv\Scripts\kaizo-agent selftest            # efectividad del agente
```

La integración continua ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) corre todo esto en cada cambio, con Python 3.11, 3.12 y 3.13.

## Métricas 100 % reales

El panel `/admin` solo cuenta **personas reales**:

- Una visita cuenta únicamente cuando el navegador ejecuta JavaScript y la confirma (los robots no lo hacen).
- Se excluyen clientes automáticos (curl, bots, monitores) y **tus propias visitas**: al entrar a `/admin`, ese navegador queda marcado como del equipo.
- Análisis y acciones hechas por robots o por el equipo se guardan marcadas y no suman.

## Publicarlo gratis (Render + TiDB, visible en MySQL Workbench)

1. Sube este proyecto a un repositorio de GitHub (el `.env` y la base local no se suben).
2. Crea una base MySQL gratis en [TiDB Cloud](https://tidbcloud.com) (plan *Starter*), crea la base `kaizo` y copia la URL de conexión.
3. En [render.com](https://render.com): **New → Blueprint** → elige el repositorio. Render lee [`render.yaml`](render.yaml).
4. Completa `DATABASE_URL` (la de TiDB, empieza con `mysql://`) y `PUBLIC_URL`. Las tablas se crean solas al arrancar.
5. Render genera `ADMIN_PASSWORD`; la ves en *Environment*.

> El plan gratis de Render se duerme tras 15 minutos sin visitas y tarda cerca de un minuto en despertar.

### Ver los datos en tiempo real con MySQL Workbench

*Database → Manage Connections → New*: host y puerto de TiDB (puerto `4000`), usuario y contraseña de TiDB, y en la pestaña **SSL** elige *Require*. Verás las tablas `users`, `sites`, `attack_events`, `scans`, `events`, `page_views`, `claims` y `user_sessions`.

> Las contraseñas de los usuarios **nunca** se guardan legibles: la columna `password_hash` contiene un hash scrypt de un solo sentido. Esto protege a tus clientes y es lo que exigen las leyes de protección de datos.

También hay un [`Dockerfile`](Dockerfile) para cualquier hosting con Docker.

## Pagos (Recurrente, Guatemala)

Planes: **Gratis** (1 sitio, 3 días de historial) y **Pro** a 5 USD/mes (10 sitios, 90 días de historial, exportación a Excel). Los límites se aplican en el servidor.

1. En Recurrente crea una cuenta comercial y una llave de prueba (`sk_test_...`) en *Configuración → Desarrolladores y API → Sandbox*.
2. Crea el webhook apuntando a `https://TU-DOMINIO/api/v1/pagos/recurrente` con los eventos `intent.succeeded` y `subscription.*`. Copia su secreto (`whsec_...`).
3. Pon `RECURRENTE_SECRET_KEY` y `RECURRENTE_WEBHOOK_SECRET` en el `.env` (o en Render). Prueba con la tarjeta `4242 4242 4242 4242`.
4. Cuando todo funcione, cambia a la llave en vivo (`sk_live_...`) y su webhook.

Cómo se protege el dinero: el pago se confirma consultando a Recurrente (nunca por la sola redirección), cada aviso se verifica con su firma Svix, y un mismo cobro nunca se cuenta dos veces. Al cancelar, el cliente conserva Pro hasta el final del mes pagado.

## Alertas por WhatsApp (todos los planes)

Desde el Centro en vivo de cada web, el dueño conecta su número y lo confirma con un código de 6 dígitos que le llega por WhatsApp. Cuando el agente empieza a frenar un ataque real, le llega un aviso (qué ataque es, la IP atacante, qué está haciendo Keizo y el enlace para verlo en vivo); cuando el atacante se rinde, le llega "Amenaza neutralizada" con el resultado. En modo monitor nunca se dice que algo se neutralizó.

El código **siempre llega al teléfono** que se conecta; nunca se muestra en pantalla. Al confirmarlo, la tarjeta de WhatsApp desaparece y queda solo el indicador «WhatsApp activo» junto al reloj del Centro en vivo (desde ahí se pausan o se quitan los avisos). Keizo envía los mensajes de una de las formas de abajo. La tarjeta nunca muestra pasos de configuración: si ninguna está lista, al tocar **Conectar** solo dice que todavía no se puede enviar el código.

### SMS desde un celular Android (opcional)

Con la app gratuita y de código abierto **SMS Gateway for Android** ([sms-gate.app](https://sms-gate.app/)) en un Android con chip (**Cloud server** → **Start service**), pon en `.env` el usuario y la contraseña que muestra la app: `SMS_GATEWAY_USER`, `SMS_GATEWAY_PASSWORD` (y `SMS_GATEWAY_URL` solo para su servidor local, por ejemplo `http://192.168.1.5:8080`). Keizo los toma sin reiniciarse (`app/services/sms.py`). Los SMS llegan a cualquier celular (Android, iPhone o básico) y cuestan lo que cobre el operador. Si hay WhatsApp configurado (Meta o vinculado), tiene prioridad sobre el SMS.

### Opción alternativa: WhatsApp vinculado por QR

1. `.venv\Scripts\python -m pip install -r requirements.txt` (instala `neonize`, el componente que habla con WhatsApp).
2. Entra a `/admin` → **WhatsApp de Keizo** → **Prefiero vincular con QR** y escanea el QR desde el teléfono que va a enviar: WhatsApp → *Dispositivos vinculados* → *Vincular un dispositivo*. El QR nunca aparece solo ni en el Centro en vivo.
3. Listo: la sesión queda en `whatsapp-kaizo.sqlite3` (secreta, no se sube a GitHub) y Keizo se reconecta sola al arrancar. Para desvincular, el botón **Desvincular** en `/admin`.

Usa un número **solo para Keizo**, no tu WhatsApp personal: WhatsApp no permite oficialmente los envíos automáticos desde cuentas normales y puede bloquear el número. Si el número que envía es el mismo que conectas como dueño de una web, los mensajes llegan a tu chat «Tú» sin notificación. `WHATSAPP_LINK=0` en `.env` apaga esta opción.

### Opción oficial: API de WhatsApp Business (Meta)

Tiene prioridad sobre el WhatsApp vinculado cuando está configurada.

1. En [developers.facebook.com](https://developers.facebook.com) crea una app de tipo *Empresa* y agrégale el producto **WhatsApp**. Meta te da un número de prueba gratis; en *WhatsApp → Configuración de la API → Para* agrega tu propio WhatsApp (con el número de prueba solo llegan mensajes a los números de esa lista).
2. En esa misma página copia el **token de acceso**, el **identificador del número de teléfono** y el **identificador de la cuenta de WhatsApp Business**. El token de esa página dura 24 h; para uno permanente crea un usuario del sistema en el Business Manager con permiso `whatsapp_business_messaging`.
3. En Keizo (en tu computadora): Centro en vivo → escribe tu número → **Conectar**. La primera vez se abre «Conecta Keizo con WhatsApp»: pega los tres datos (el token nunca se vuelve a mostrar) y toca **Conectar y enviarme el PIN**. Keizo los comprueba con Meta, crea las plantillas `kaizo_codigo` (autenticación, botón *Copiar código*), `kaizo_ataque_en_curso` y `kaizo_amenaza_neutralizada` (utilidad), los guarda en `.env` y manda el PIN a tu número (`app/services/wa_setup.py`). Si el token venció, vuelve a esa página y pega uno nuevo.
4. No hace falta reiniciar Keizo: toma los datos nuevos del `.env` solo. Por consola (servidores): `.venv\Scripts\python scripts\whatsapp_setup.py` y `... probar 502XXXXXXXX`.

Mientras Meta revisa las plantillas, escribe «hola» desde tu WhatsApp al número que envía: durante 24 h Keizo puede mandarte el código y los avisos como texto normal. Para clientes reales, registra tu propio número de empresa en Meta (en vez del de prueba).

Para no molestar ni gastar saldo: un combate = un aviso, al menos 10 minutos entre avisos de una misma web y un máximo diario por persona (`WHATSAPP_DAILY_LIMIT`). Si WhatsApp falla, la protección sigue igual: el aviso nunca frena al agente.

## MySQL local con Workbench

1. Abre `database/setup_mysql.local.sql` en MySQL Workbench con tu usuario `root` y ejecútalo (crea la base `kaizo` y sus usuarios).
2. Copia tus datos actuales: `.venv\Scripts\python scripts\migrate_to_mysql.py "mysql://kaizo_app:CLAVE@127.0.0.1:3306/kaizo"`.
3. Pon esa misma URL en `DATABASE_URL` dentro de `.env` y reinicia el servidor.

Las credenciales están en `database/credenciales.local.txt` (no se suben a GitHub).

## Reglas de seguridad del producto

- El análisis profundo **solo** se hace en dominios verificados por su dueño (DNS o archivo). Nunca agregues funciones que analicen a fondo webs ajenas.
- El escáner bloquea redes privadas e internas (anti-SSRF) y no sigue redirecciones a otros dominios.
- Contraseñas con scrypt; sesiones y claves del agente guardadas solo como hash.
- Nunca prometas "imposible de hackear": ningún sistema lo es. Keizo detecta, bloquea lo conocido y avisa rápido.
