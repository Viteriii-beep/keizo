"""Catálogo de problemas (en español sencillo) y cálculo de la puntuación."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = ("critical", "high", "medium", "low", "info")
WEIGHTS = {"critical": 30, "high": 15, "medium": 8, "low": 3, "info": 0}
LABELS = {"critical": "Crítico", "high": "Alto", "medium": "Medio", "low": "Bajo", "info": "Aviso"}


@dataclass(frozen=True)
class Spec:
    severity: str
    title: str
    description: str
    fix: str


FINDINGS: dict[str, Spec] = {
    # --- Análisis rápido (lo que cualquiera ve desde afuera) ---
    "site_down": Spec(
        "critical",
        "Tu web no responde",
        "Intentamos abrir tu página y no cargó. Tus clientes pueden estar viendo un error ahora mismo.",
        "Revisa tu hosting o servidor. Si usas un proveedor, contáctalo y compártele este reporte.",
    ),
    "server_error": Spec(
        "high",
        "Tu web responde con un error ({status})",
        "La página principal devuelve un error del servidor. Puede ser una caída parcial o una falla en el código.",
        "Revisa los registros (logs) del servidor o contacta a tu proveedor de hosting.",
    ),
    "no_https": Spec(
        "critical",
        "Tu web no tiene HTTPS",
        "La conexión con tu página no está cifrada. Cualquiera en la misma red WiFi puede ver o cambiar lo que "
        "tus clientes envían, y los navegadores la marcan como 'No segura'.",
        "Activa un certificado SSL gratuito (Let's Encrypt). En la mayoría de hostings se hace con un clic.",
    ),
    "tls_invalid": Spec(
        "critical",
        "Tu certificado SSL no es válido",
        "Los navegadores les muestran una advertencia roja a tus visitantes. Motivo: {reason}.",
        "Renueva o reinstala el certificado SSL. Si es de otro dominio, emite uno para el tuyo.",
    ),
    "tls_chain_incomplete": Spec(
        "medium",
        "A tu certificado SSL le falta la cadena intermedia",
        "La mayoría de navegadores lo resuelven solos, pero algunas apps, integraciones de pago y celulares "
        "antiguos mostrarán un error de seguridad al entrar a tu web.",
        "Instala el certificado con la cadena completa (archivo 'fullchain'). Tu hosting puede hacerlo por ti.",
    ),
    "tls_expiring_soon": Spec(
        "high",
        "Tu certificado SSL vence en {days} días",
        "Cuando venza, tu web mostrará una advertencia de seguridad y perderás visitas y ventas.",
        "Renuévalo ya, o activa la renovación automática en tu hosting.",
    ),
    "tls_expiring": Spec(
        "medium",
        "Tu certificado SSL vence en {days} días",
        "Con renovación automática ya debería haberse renovado. Puede que la renovación esté fallando; "
        "si se pasa la fecha, tu web mostrará una advertencia de seguridad.",
        "Revisa que la renovación automática funcione, o renuévalo manualmente.",
    ),
    "no_https_redirect": Spec(
        "medium",
        "Tu web no redirige a HTTPS",
        "Si alguien escribe tu dirección sin 'https', entra a la versión sin cifrar de tu web.",
        "Configura una redirección 301 de http:// a https:// en tu servidor o hosting.",
    ),
    "missing_hsts": Spec(
        "medium",
        "Falta la protección HSTS",
        "Sin esta cabecera, un atacante en una red pública puede obligar a tus visitantes a usar la versión "
        "sin cifrar de tu web.",
        "Agrega la cabecera: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    "missing_csp": Spec(
        "medium",
        "Falta la Política de Seguridad de Contenido (CSP)",
        "La CSP limita qué código puede ejecutarse en tu web. Sin ella, si alguien logra inyectar código "
        "malicioso (XSS), el navegador lo ejecuta sin preguntar.",
        "Agrega la cabecera Content-Security-Policy. Empieza en modo Report-Only para no romper nada.",
    ),
    "missing_frame_protection": Spec(
        "low",
        "Tu web se puede incrustar en otras páginas",
        "Un atacante podría mostrar tu web dentro de una página falsa para engañar a tus usuarios y hacerlos "
        "dar clics sin darse cuenta (clickjacking).",
        "Agrega X-Frame-Options: SAMEORIGIN, o frame-ancestors 'self' en tu CSP.",
    ),
    "missing_nosniff": Spec(
        "low",
        "Falta la cabecera X-Content-Type-Options",
        "Sin ella, algunos navegadores pueden interpretar archivos de forma insegura.",
        "Agrega: X-Content-Type-Options: nosniff",
    ),
    "missing_referrer_policy": Spec(
        "low",
        "Falta la política de Referrer",
        "Tu web puede estar enviándoles a otros sitios las direcciones completas que visitan tus usuarios, "
        "a veces con datos privados.",
        "Agrega: Referrer-Policy: strict-origin-when-cross-origin",
    ),
    "server_version_leak": Spec(
        "low",
        "Tu servidor revela su versión ({value})",
        "Los atacantes usan esta información para buscar fallas conocidas de esa versión exacta.",
        "Oculta la versión (Apache: ServerTokens Prod · Nginx: server_tokens off).",
    ),
    "powered_by_leak": Spec(
        "low",
        "Tu web revela la tecnología que usa ({value})",
        "Les ahorra trabajo a los atacantes: saben qué fallas probar.",
        "Elimina la cabecera X-Powered-By (en PHP: expose_php = Off).",
    ),
    "php_eol": Spec(
        "high",
        "Tu web usa una versión de PHP sin soporte ({value})",
        "Esa versión ya no recibe parches de seguridad: las fallas nuevas que se descubran no se van a corregir.",
        "Actualiza PHP a una versión con soporte desde el panel de tu hosting (haz una copia de seguridad antes).",
    ),
    "cms_version_leak": Spec(
        "low",
        "Tu web muestra su versión de {cms}",
        "Si esa versión tiene fallas conocidas, los robots de ataque la detectan automáticamente.",
        "Mantén {cms} actualizado y oculta la etiqueta 'generator'.",
    ),
    "insecure_cookies": Spec(
        "low",
        "Cookies sin protección: {names}",
        "Algunas cookies no tienen los atributos Secure o HttpOnly. Se podrían robar por una red insegura o "
        "con código malicioso.",
        "Configura tus cookies con los atributos Secure, HttpOnly y SameSite.",
    ),
    "mixed_content": Spec(
        "medium",
        "Tu web carga código sin cifrar",
        "Tu página segura carga scripts o marcos por http://. Un atacante en la red podría cambiarlos por código malicioso.",
        "Cambia esas direcciones a https://. Por ejemplo: {example}",
    ),
    # --- Análisis profundo (solo con la web verificada) ---
    "exposed_env": Spec(
        "critical",
        "Tu archivo .env está expuesto",
        "Cualquiera puede descargar este archivo, que normalmente tiene las contraseñas de la base de datos y "
        "llaves secretas. Es una de las causas más comunes de hackeos.",
        "Bloquea YA el acceso público al archivo y cambia todas las contraseñas y llaves que contenga.",
    ),
    "exposed_git": Spec(
        "critical",
        "El código fuente de tu web está expuesto (.git)",
        "Cualquiera puede descargar todo tu código, con su historial, y buscar contraseñas o fallas.",
        "Bloquea el acceso a la carpeta .git en tu servidor y revisa si había contraseñas en el código.",
    ),
    "exposed_config_backup": Spec(
        "critical",
        "Hay una copia de tu configuración expuesta ({path})",
        "El archivo contiene la contraseña de tu base de datos.",
        "Borra el archivo del servidor y cambia la contraseña de la base de datos.",
    ),
    "exposed_db_dump": Spec(
        "critical",
        "Hay una copia de tu base de datos expuesta ({path})",
        "Cualquiera puede descargar los datos de tu web, incluidos los de tus clientes.",
        "Borra el archivo del servidor ya. Guarda las copias de seguridad fuera de la carpeta pública.",
    ),
    "exposed_archive": Spec(
        "high",
        "Hay un archivo comprimido descargable ({path})",
        "Parece una copia de seguridad de tu sitio. Puede contener código y contraseñas.",
        "Bórralo del servidor y guarda las copias fuera de la carpeta pública.",
    ),
    "exposed_htpasswd": Spec(
        "high",
        "Tu archivo de contraseñas .htpasswd está expuesto",
        "Contiene usuarios y contraseñas cifradas que se pueden intentar descifrar.",
        "Bloquea el acceso público al archivo y cambia esas contraseñas.",
    ),
    "exposed_phpinfo": Spec(
        "medium",
        "Una página de diagnóstico es pública ({path})",
        "Muestra detalles internos de tu servidor que le sirven a un atacante.",
        "Borra ese archivo del servidor.",
    ),
    "exposed_server_status": Spec(
        "medium",
        "El panel de estado del servidor es público",
        "Muestra en tiempo real quién visita tu web y qué páginas.",
        "Restringe /server-status solo a tu IP, o desactívalo.",
    ),
    "exposed_ds_store": Spec(
        "low",
        "Se expone un archivo .DS_Store",
        "Revela los nombres de archivos y carpetas de tu servidor.",
        "Borra los archivos .DS_Store del servidor.",
    ),
    "directory_listing": Spec(
        "medium",
        "Se pueden ver los archivos de tus carpetas ({path})",
        "Cualquiera puede navegar tus carpetas como si fuera un explorador de archivos.",
        "Desactiva el listado de directorios (Apache: Options -Indexes).",
    ),
    "wp_user_enum": Spec(
        "medium",
        "Se pueden ver los usuarios de tu WordPress",
        "Los atacantes ya tienen los nombres de usuario ({names}); solo les falta adivinar la contraseña.",
        "Restringe el endpoint /wp-json/wp/v2/users o usa un plugin de seguridad que lo bloquee.",
    ),
    "wp_xmlrpc": Spec(
        "medium",
        "XML-RPC de WordPress está activo",
        "Permite probar cientos de contraseñas en una sola petición. Es muy usado en ataques de fuerza bruta.",
        "Desactiva xmlrpc.php si no lo usas (la mayoría de webs no lo necesita).",
    ),
    "phpmyadmin_exposed": Spec(
        "high",
        "phpMyAdmin está accesible desde internet",
        "Es la puerta directa a tu base de datos, y los robots la atacan todo el día.",
        "Restringe el acceso por IP, agrégale otra contraseña o quítalo del servidor público.",
    ),
    "login_exposed": Spec(
        "info",
        "Tu panel de acceso es público ({path})",
        "No es una falla en sí, pero recibe ataques de robots que prueban contraseñas.",
        "Activa la verificación en dos pasos (2FA) y limita los intentos de inicio de sesión.",
    ),
}


class _Blank(dict):
    def __missing__(self, key: str) -> str:
        return ""


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


class Report:
    """Acumula problemas y aciertos de un análisis."""

    def __init__(self, domain: str, kind: str):
        self.domain = domain
        self.kind = kind
        self.findings: list[dict] = []
        self.passed: list[str] = []
        self.meta: dict = {}

    def fail(self, finding_id: str, evidence: str = "", **values: object) -> None:
        if self.has(finding_id):
            return
        spec = FINDINGS[finding_id]
        fmt = _Blank({k: str(v) for k, v in values.items()})
        self.findings.append(
            {
                "id": finding_id,
                "severity": spec.severity,
                "title": spec.title.format_map(fmt),
                "description": spec.description.format_map(fmt),
                "fix": spec.fix.format_map(fmt),
                "evidence": str(evidence or "")[:300],
            }
        )

    def ok(self, text: str) -> None:
        if text not in self.passed:
            self.passed.append(text)

    def has(self, *finding_ids: str) -> bool:
        return any(f["id"] in finding_ids for f in self.findings)

    @property
    def score(self) -> int:
        if self.has("site_down"):
            return 0
        return max(0, 100 - sum(WEIGHTS[f["severity"]] for f in self.findings))

    def to_dict(self) -> dict:
        findings = sorted(self.findings, key=lambda f: SEVERITIES.index(f["severity"]))
        score = self.score
        return {
            "domain": self.domain,
            "kind": self.kind,
            "score": score,
            "grade": grade_for(score),
            "findings": findings,
            "passed": list(self.passed),
            "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES},
            "meta": self.meta,
        }
