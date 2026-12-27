# Keizo Agent

Protección en tiempo real para webs y APIs. Se pone delante de tu aplicación y **bloquea los ataques antes de que lleguen a tu código**.

## Qué bloquea

| Ataque | Ejemplo |
|---|---|
| Inyección SQL | `' OR '1'='1`, `UNION SELECT`, ataques ciegos por tiempo |
| XSS (código en la página) | `<script>`, `onerror=`, `javascript:` |
| Ejecución de comandos | `; cat /etc/passwd`, `$(whoami)`, reverse shells |
| Robo de archivos | `../../etc/passwd`, `php://filter` |
| Red interna (SSRF) | metadatos de la nube, `http://127.0.0.1` |
| Log4Shell, plantillas, XXE | `${jndi:...}`, `{{7*7}}`, `<!ENTITY ... SYSTEM>` |
| Archivos secretos | `/.env`, `/.git/`, copias de seguridad, `phpinfo.php` |
| Robots de ataque | sqlmap, nikto, nuclei, wpscan... |
| Fuerza bruta | demasiados intentos de inicio de sesión |
| Exceso de peticiones | limita y bloquea temporalmente IPs abusivas |

Detecta ataques escondidos con varias capas de codificación (`%252527`), escapes (`\u0027`), base64, entidades HTML, Unicode de ancho completo y comentarios (`UNION/**/SELECT`).

## Escudo anti-IA

Los ataques hechos con IA no se cansan: prueban cientos de variantes, las camuflan y cambian de IP. El agente los frena con cinco capas:

| Capa | Qué hace |
|---|---|
| Ataques camuflados | Desarma base64, escapes y codificación en capas antes de revisar (`evasion`). |
| Reincidencia adaptativa | Tras su primer ataque, la IP queda en sospecha 15 min y sus variantes se bloquean con menos evidencia (`adaptive`). Si insiste, se bloquea toda la IP: 15 min → 1 h → 4 h → hasta 24 h. |
| Bots y agentes de IA | Reconoce scripts que se hacen pasar por navegadores y herramientas de automatización (Playwright, Selenium, scripts) cuando además intentan algo sospechoso (`aibot`). Solos, no bloquean: las integraciones legítimas siguen funcionando. |
| Inyección de prompt | Protege tus chatbots y asistentes: tokens de chat (`<\|im_start\|>`, `[INST]`), "ignore previous instructions", robo del prompt del sistema, jailbreaks e instrucciones invisibles (`promptinj`). En las rutas de IA (`/chat`, `/api/chat`, `/assistant`... o las tuyas con `ai_paths`) se bloquea al primer intento. |
| Red Keizo | Si una IP atacó webs de al menos dos dueños distintos protegidos por Keizo, tu agente la bloquea antes de que llegue a ti (`network`). Se actualiza con cada reporte al panel y caduca sola. |

Opcional: `block_ai_crawlers=True` (o `KAIZO_BLOCK_AI_CRAWLERS=1`) bloquea los robots que copian tu contenido para entrenar IA (GPTBot, CCBot, Bytespider...). No afecta a Google ni a los buscadores.

## Instalación

```bash
pip install kaizo-agent            # middleware para apps Python
pip install "kaizo-agent[proxy]"   # modo proxy, para cualquier app
```

### FastAPI / Starlette

```python
from kaizo_agent import KaizoMiddleware

app.add_middleware(KaizoMiddleware, api_key="kz_...", endpoint="https://tu-panel-kaizo")
```

### Flask / Django (WSGI)

```python
from kaizo_agent import KaizoWSGIMiddleware

app.wsgi_app = KaizoWSGIMiddleware(app.wsgi_app, api_key="kz_...", endpoint="https://tu-panel-kaizo")
```

### Cualquier app (PHP, WordPress, Node, Ruby...)

```bash
kaizo-agent proxy --upstream http://127.0.0.1:3000 --port 8080 --api-key kz_... --endpoint https://tu-panel-kaizo
```

Si tu servidor está detrás de un balanceador o de Cloudflare, indica su red con `--trusted-proxy` (o `KAIZO_TRUSTED_PROXIES`) para que el agente vea la IP real del visitante.

## Modo monitor

Para los primeros días usa `mode="monitor"` (o `KAIZO_MODE=monitor`): el agente registra lo que habría bloqueado sin bloquear nada, así compruebas que no afecta a clientes reales.

## Medir la efectividad

```bash
kaizo-agent selftest
```

Pasa más de 150 ataques reales (incluidos los camuflados y los de inyección de prompt) y 100 visitas normales por el motor, y muestra cuántos ataques bloqueó y cuántas visitas legítimas habría bloqueado por error.

> Ningún sistema de seguridad es infalible. Keizo reduce drásticamente el riesgo, pero mantén tu software actualizado y usa contraseñas fuertes.

## Variables de entorno

`KAIZO_MODE`, `KAIZO_API_KEY`, `KAIZO_ENDPOINT`, `KAIZO_BLOCK_THRESHOLD`, `KAIZO_RATE_LIMIT`, `KAIZO_RATE_WINDOW`, `KAIZO_LOGIN_MAX_ATTEMPTS`, `KAIZO_BAN_SECONDS`, `KAIZO_BAN_MAX_SECONDS`, `KAIZO_SUSPECT_SECONDS`, `KAIZO_AI_PATHS`, `KAIZO_BLOCK_AI_CRAWLERS`, `KAIZO_SHARED_BLOCKLIST`, `KAIZO_TRUSTED_PROXIES`, `KAIZO_ALLOW_IPS`, `KAIZO_SKIP_PATHS`, `KAIZO_DISABLED_RULES`, `KAIZO_SECURITY_HEADERS`.
