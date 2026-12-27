"""Textos visibles compartidos por las plantillas."""

ATTACK_CATEGORIES: dict[str, str] = {
    "sqli": "Inyección SQL",
    "xss": "Código malicioso en la página",
    "traversal": "Robo de archivos",
    "rce": "Ejecución de comandos",
    "ssrf": "Ataque a la red interna",
    "jndi": "Log4Shell",
    "ssti": "Inyección de plantillas",
    "xxe": "Ataque con XML",
    "sensitive": "Archivos secretos",
    "exploit": "Exploit conocido",
    "scanner": "Robot de ataque",
    "protocol": "Petición anómala",
    "bruteforce": "Fuerza bruta",
    "ratelimit": "Exceso de peticiones",
    "banned": "IP bloqueada",
    # Escudo anti-IA
    "promptinj": "Inyección de prompt",
    "evasion": "Ataque camuflado",
    "aibot": "Bot de IA",
    "adaptive": "IA probando variantes",
    "network": "Atacante de la red Keizo",
    "aicrawler": "Robot de IA copiando",
}

# Centro en vivo: qué intenta cada ataque y cómo lo frena Keizo, en palabras de cliente (no de programador).
ATTACK_PLAYBOOK: dict[str, tuple[str, str]] = {
    "sqli": (
        "Mete comandos de base de datos en un enlace o formulario para leer o borrar tus datos.",
        "Reconoce los comandos aunque vengan camuflados y corta la petición antes de que toque tu base de datos.",
    ),
    "xss": (
        "Intenta esconder código en tu web para robar las sesiones de tus clientes.",
        "Detecta el código escondido y rechaza la petición: tus clientes nunca lo ven.",
    ),
    "traversal": (
        "Pide archivos internos de tu servidor saliéndose de las carpetas públicas.",
        "Bloquea toda ruta que intente salir de tu web: no se entrega ningún archivo.",
    ),
    "rce": (
        "Intenta ejecutar comandos en tu servidor para tomar el control.",
        "Reconoce el comando dentro de la petición y la corta antes de que se ejecute.",
    ),
    "ssrf": (
        "Intenta usar tu web como puente para entrar a redes internas o a la nube.",
        "Rechaza las direcciones internas que vienen dentro de la petición.",
    ),
    "jndi": (
        "Explota la falla Log4Shell para tomar el control del servidor.",
        "Reconoce la trampa aunque venga disfrazada y la bloquea en la entrada.",
    ),
    "ssti": (
        "Mete código en las plantillas de tu web para que tu servidor lo ejecute.",
        "Detecta las expresiones de plantilla y rechaza la petición.",
    ),
    "xxe": (
        "Envía un XML trampa para leer archivos de tu servidor.",
        "Bloquea el XML con referencias externas antes de que se procese.",
    ),
    "sensitive": (
        "Busca archivos secretos: contraseñas, copias de seguridad o configuraciones.",
        "Niega el acceso a esos archivos: el atacante se va con las manos vacías.",
    ),
    "exploit": (
        "Prueba una falla pública conocida para entrar.",
        "La reconoce por su firma y la bloquea antes de que llegue a tu web.",
    ),
    "scanner": (
        "Una herramienta automática recorre tu web buscando puntos débiles.",
        "Reconoce la herramienta y le cierra la puerta.",
    ),
    "protocol": (
        "Envía peticiones malformadas para confundir a tu servidor.",
        "Rechaza todo lo que no sigue las reglas de la web.",
    ),
    "bruteforce": (
        "Prueba contraseñas una tras otra para entrar a una cuenta.",
        "Corta los intentos de inicio de sesión y expulsa su IP.",
    ),
    "ratelimit": (
        "Satura tu web con cientos de peticiones seguidas.",
        "Frena su velocidad para que tu web siga rápida para tus clientes.",
    ),
    "banned": (
        "Una IP ya expulsada volvió a intentarlo.",
        "La rechaza al instante, sin dejarle hacer nada.",
    ),
    "promptinj": (
        "Intenta manipular la IA de tu web con instrucciones ocultas.",
        "Detecta las instrucciones escondidas y corta la petición.",
    ),
    "evasion": (
        "Esconde el ataque con codificaciones para pasar desapercibido.",
        "Lo decodifica, ve el ataque real y lo bloquea.",
    ),
    "aibot": (
        "Un robot se hace pasar por una persona con navegador.",
        "Nota que le faltan las huellas de un navegador real y lo bloquea.",
    ),
    "adaptive": (
        "Prueba variantes del mismo ataque buscando un hueco.",
        "Como ya atacó, Keizo bloquea sus variantes con menos evidencia.",
    ),
    "network": (
        "Esta IP ya atacó otras webs protegidas por Keizo.",
        "La bloquea en la entrada, antes de que pueda atacarte.",
    ),
    "aicrawler": (
        "Un robot de IA intenta copiar tu contenido.",
        "Lo bloquea, como lo pide tu configuración.",
    ),
}
ATTACK_PLAYBOOK_DEFAULT = (
    "Envía peticiones con intenciones maliciosas a tu web.",
    "Reconoce el ataque y rechaza la petición antes de que llegue a tu web.",
)

# Gravedad de cada tipo de ataque (lo que podría causar si pasara), para el Centro en vivo.
ATTACK_SEVERITY: dict[str, str] = {
    "sqli": "critical",
    "rce": "critical",
    "jndi": "critical",
    "ssti": "critical",
    "xxe": "critical",
    "traversal": "critical",
    "ssrf": "critical",
    "xss": "high",
    "sensitive": "high",
    "exploit": "high",
    "bruteforce": "high",
    "network": "high",
    "promptinj": "high",
    "evasion": "high",
    "adaptive": "high",
    "scanner": "medium",
    "ratelimit": "medium",
    "aibot": "medium",
    "banned": "medium",
    "protocol": "low",
    "aicrawler": "low",
}

SEVERITY_LABELS: dict[str, str] = {
    "critical": "Crítico",
    "high": "Alto",
    "medium": "Medio",
    "low": "Bajo",
    "info": "Aviso",
}
