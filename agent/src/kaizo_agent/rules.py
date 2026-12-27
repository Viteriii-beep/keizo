"""Reglas de detección.

Cada regla suma puntos de riesgo; la petición se bloquea cuando el total llega al
umbral (5 por defecto). Las firmas inequívocas valen 5 (bloqueo inmediato) y las
señales débiles valen menos, así un texto normal nunca se bloquea por una sola
coincidencia ambigua.

Todas las expresiones se evalúan sobre texto ya normalizado (minúsculas, decodificado)
y usan repeticiones acotadas ({0,N}) para que no se puedan usar para tumbar el agente
con textos gigantes (ReDoS).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Dónde se busca cada regla.
T_PATH = "path"
T_QUERY = "query"
T_BODY = "body"
T_COOKIE = "cookie"
T_HEADER = "header"
T_UA = "ua"

INJECTION = frozenset({T_PATH, T_QUERY, T_BODY, T_COOKIE})
PARAMS = frozenset({T_QUERY, T_BODY})
PATH_ONLY = frozenset({T_PATH})
BODY_ONLY = frozenset({T_BODY})
UA_ONLY = frozenset({T_UA})
ANYWHERE = frozenset({T_PATH, T_QUERY, T_BODY, T_COOKIE, T_HEADER, T_UA})

CRITICAL, HIGH, MEDIUM, LOW = 5, 4, 3, 2

CATEGORY_LABELS: dict[str, str] = {
    "sqli": "Inyección SQL",
    "xss": "Inyección de código en la página (XSS)",
    "traversal": "Robo de archivos del servidor",
    "rce": "Ejecución de comandos en el servidor",
    "ssrf": "Ataque a la red interna (SSRF)",
    "jndi": "Log4Shell / JNDI",
    "ssti": "Inyección de plantillas",
    "xxe": "Ataque con XML (XXE)",
    "sensitive": "Acceso a archivos secretos",
    "exploit": "Exploit conocido",
    "scanner": "Robot o escáner de ataque",
    "protocol": "Petición anómala",
    "bruteforce": "Fuerza bruta en el login",
    "ratelimit": "Exceso de peticiones",
    "banned": "IP bloqueada temporalmente",
    # Escudo anti-IA
    "promptinj": "Inyección de prompt contra tu IA",
    "evasion": "Ataque camuflado con codificación",
    "aibot": "Bot automatizado o agente de IA",
    "adaptive": "Atacante insistente probando variantes",
    "network": "Atacante detectado en la red Keizo",
    "aicrawler": "Robot de IA copiando tu contenido",
}

# Regla opcional: solo se activa con block_ai_crawlers=True.
AI_CRAWLER_RULE = "aicrawler-user-agent"


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    category: str
    score: int
    pattern: re.Pattern[str]
    targets: frozenset[str]
    # Si es True, la regla se evalúa aunque el valor no tenga caracteres sospechosos
    # (por ejemplo, rutas de archivos secretos o nombres de escáneres).
    always: bool = False


def _r(rule_id: str, category: str, score: int, pattern: str, targets: frozenset[str], always: bool = False) -> Rule:
    return Rule(rule_id, category, score, re.compile(pattern, re.S), targets, always)


# Eventos HTML que ejecutan JavaScript (onerror, onload, ontoggle...).
_EVENTS = (
    r"on(?:abort|afterprint|animation\w{0,10}|auxclick|before\w{1,15}|begin|blur|cancel|canplay\w{0,8}|change"
    r"|click|close|contextmenu|copy|cuechange|cut|dblclick|drag\w{0,5}|drop|durationchange|end|ended|error"
    r"|focus\w{0,3}|formdata|fullscreen\w{0,6}|hashchange|input|invalid|key\w{1,5}|load\w{0,5}|message"
    r"|mouse\w{1,6}|offline|online|page\w{1,4}|paste|pause|play\w{0,4}|pointer\w{1,10}|popstate|progress"
    r"|ratechange|repeat|reset|resize|scroll\w{0,3}|search|seek\w{1,3}|select\w{0,6}|show|stalled|start"
    r"|storage|submit|suspend|timeupdate|toggle|touch\w{1,6}|transition\w{1,6}|unload|volumechange"
    r"|waiting|wheel)"
)
# Separadores que usan los atacantes para encadenar comandos de sistema.
_SHELL = r"(?:[;|`&\n]|\$\()"

RULES: tuple[Rule, ...] = (
    # ------------------------------------------------------------ Inyección SQL
    _r("sqli-union", "sqli", CRITICAL, r"\bunion(?:\s{1,5}(?:all|distinct))?\s{0,5}\(?\s{0,5}select\b", INJECTION),
    _r(
        "sqli-tautology",
        "sqli",
        CRITICAL,
        r"['\"`]\s{0,5}\)?\s{0,5}(?:or|and|xor|\|\||&&)\s{0,5}\(?\s{0,5}['\"`]?[\w-]{1,20}['\"`]?\s{0,5}"
        r"(?:=|<>|!=|<=?|>=?|\blike\b|\bis\b)\s{0,5}\(?\s{0,5}['\"`]?[\w-]{1,20}",
        INJECTION,
    ),
    _r("sqli-tautology-empty", "sqli", CRITICAL, r"['\"`]\s{0,5}(?:or|and)\s{0,5}['\"`]{2}\s{0,5}=\s{0,5}['\"`]", INJECTION),
    _r(
        "sqli-tautology-numeric",
        "sqli",
        CRITICAL,
        r"\b(?:or|and|xor)\s{1,5}(\d{1,10})\s{0,5}(?:=|<=|>=|like)\s{0,5}\1\b",
        INJECTION,
    ),
    _r("sqli-comment-end", "sqli", CRITICAL, r"['\"`]\s{0,5}\)?\s{0,5}(?:--[\s-]{0,5}$|#\s{0,5}$|/\*)", INJECTION),
    _r(
        "sqli-stacked",
        "sqli",
        CRITICAL,
        r";\s{0,5}(?:(?:drop|truncate|alter|create)\s{1,5}(?:table|database|schema|view|procedure|function|user|index)"
        r"|delete\s{1,5}from|insert\s{1,5}into|update\s{1,5}\w{1,64}\s{1,5}set|exec(?:ute)?\s{1,5}(?:xp_|sp_|master\.)"
        r"|declare\s{1,5}@|shutdown\b|select\s{1,5}(?:pg_sleep|sleep|benchmark|load_file|@@|\*\s{1,5}from\b))",
        INJECTION,
    ),
    _r(
        "sqli-time",
        "sqli",
        CRITICAL,
        r"\b(?:sleep|pg_sleep)\s{0,5}\(\s{0,5}\d{1,4}(?:\.\d{1,3})?\s{0,5}\)|\bbenchmark\s{0,5}\(\s{0,5}\d{3,}\s{0,5},"
        r"|\bwaitfor\s{1,5}(?:delay|time)\s{1,5}'",
        INJECTION,
    ),
    _r(
        "sqli-schema",
        "sqli",
        CRITICAL,
        r"\b(?:information_schema|pg_catalog\.|sysobjects|syscolumns|mysql\.user|sqlite_master|all_tables|user_tables)\b",
        INJECTION,
    ),
    _r(
        "sqli-functions",
        "sqli",
        CRITICAL,
        r"\b(?:xp_cmdshell|load_file\s{0,5}\(|into\s{1,5}(?:out|dump)file\b|extractvalue\s{0,5}\(|updatexml\s{0,5}\("
        r"|utl_inaddr\.|utl_http\.|dbms_pipe\.|sys_eval\s{0,5}\()|@@(?:version|datadir|hostname|basedir)",
        INJECTION,
    ),
    _r("sqli-versioned-comment", "sqli", CRITICAL, r"/\*!\d{0,6}", INJECTION),
    _r("sqli-order-probe", "sqli", CRITICAL, r"\border\s{1,5}by\s{1,5}\d{1,3}\s{0,5}(?:--|#|/\*)", INJECTION),
    _r(
        "sqli-encoding",
        "sqli",
        HIGH,
        r"\b(?:char|chr|nchar)\s{0,5}\(\s{0,5}\d{1,3}(?:\s{0,5},\s{0,5}\d{1,3}){2,}\s{0,5}\)"
        r"|\b(?:concat|concat_ws|group_concat)\s{0,5}\(\s{0,5}(?:0x[0-9a-f]{2,}|char\s{0,5}\(|@@|user\s{0,5}\(|version\s{0,5}\(|database\s{0,5}\()",
        INJECTION,
    ),
    _r("sqli-select-from", "sqli", LOW, r"\bselect\b[\s\w*,.()`'\"]{1,120}?\bfrom\b", INJECTION),
    _r("sqli-select-star", "sqli", LOW, r"\bselect\s{1,5}\*\s{1,5}from\b", INJECTION),
    # ---------------------------------------------------------------------- XSS
    _r("xss-script-tag", "xss", CRITICAL, r"<\s{0,5}/?\s{0,5}script\b", INJECTION),
    _r(
        "xss-event-handler",
        "xss",
        CRITICAL,
        rf"<\s{{0,5}}[a-z][a-z0-9:-]{{0,20}}\b[^<>]{{0,250}}?[\s/\"']{_EVENTS}\s{{0,5}}=",
        INJECTION,
    ),
    _r("xss-attribute-break", "xss", CRITICAL, rf"['\"]\s{{0,5}}/?\s{{0,5}}{_EVENTS}\s{{0,5}}=", INJECTION),
    _r(
        "xss-js-uri-attr",
        "xss",
        CRITICAL,
        r"(?:href|src|action|formaction|data|xlink:href|background|poster|srcset)\s{0,5}=\s{0,5}['\"]?\s{0,5}(?:java|vb)script\s{0,5}:",
        INJECTION,
    ),
    _r(
        "xss-js-uri-code",
        "xss",
        CRITICAL,
        r"(?:java|vb)script\s{0,5}:\s{0,5}(?:alert|prompt|confirm|eval|fetch|document|window|location|this|top|parent|self|import|\(|throw|new\s)",
        INJECTION,
    ),
    _r("xss-js-uri", "xss", MEDIUM, r"^\s{0,5}(?:java|vb)script\s{0,5}:", INJECTION),
    _r(
        "xss-dangerous-tag",
        "xss",
        MEDIUM,
        r"<\s{0,5}(?:iframe|frame|frameset|object|embed|applet|base|meta|form|svg|math|isindex|xss|style|link)\b",
        INJECTION,
    ),
    _r(
        "xss-dom-sink",
        "xss",
        MEDIUM,
        r"\b(?:document\s{0,5}\.\s{0,5}(?:cookie|domain|write(?:ln)?)|window\s{0,5}\.\s{0,5}(?:location|name|open))\b"
        r"|\.(?:inner|outer)html\s{0,5}=|\bfromcharcode\s{0,5}\(|\batob\s{0,5}\(|\bnew\s{1,5}function\s{0,5}\("
        r"|\bset(?:timeout|interval)\s{0,5}\(\s{0,5}['\"`]",
        INJECTION,
    ),
    _r("xss-js-call", "xss", LOW, r"\b(?:alert|prompt|confirm|eval)\s{0,5}(?:\(|`)", INJECTION),
    _r("xss-js-break", "xss", CRITICAL, r"['\"`]\s{0,5}[-+*/;,]\s{0,5}(?:alert|prompt|confirm|eval)\s{0,5}(?:\(|`)", INJECTION),
    _r(
        "xss-data-uri",
        "xss",
        CRITICAL,
        r"data:\s{0,5}(?:text/html|application/(?:x-)?javascript)|base64,\s{0,5}(?:phnjcmlwd|pglmcmft)",
        INJECTION,
    ),
    _r("xss-srcdoc", "xss", CRITICAL, r"\bsrcdoc\s{0,5}=", INJECTION),
    _r("xss-css", "xss", MEDIUM, r"\bexpression\s{0,5}\(|-moz-binding\s{0,5}:|behavior\s{0,5}:\s{0,5}url\s{0,5}\(", INJECTION),
    _r("xss-angular", "xss", CRITICAL, r"\{\{[^{}]{0,80}?(?:constructor|\$on|\$eval|\$event)", INJECTION),
    # ------------------------------------------------- Robo de archivos (LFI)
    _r(
        "lfi-traversal",
        "traversal",
        CRITICAL,
        r"(?:\.\.[/\\]){2,}|(?:\.\.[/\\]){1,10}(?:etc|proc|windows|winnt|boot|var|usr|root|home)\b",
        INJECTION,
    ),
    _r("lfi-traversal-single", "traversal", MEDIUM, r"(?:^|[/\\=])\.\.[/\\]", INJECTION),
    _r(
        "lfi-system-file",
        "traversal",
        CRITICAL,
        r"/etc/(?:passwd|shadow|group|hosts|issue|crontab|sudoers)\b|/proc/(?:self|\d{1,6})/(?:environ|cmdline|fd|maps|status)"
        r"|\bwin\.ini\b|\bboot\.ini\b|/\.ssh/|\bid_[rd]sa\b|/\.aws/credentials",
        INJECTION,
    ),
    _r("lfi-windows-path", "traversal", MEDIUM, r"\b[a-z]:\\{1,2}(?:windows|winnt)\\", INJECTION),
    _r(
        "lfi-wrapper",
        "traversal",
        CRITICAL,
        r"\b(?:php|phar|zip|expect|glob|compress\.zlib|compress\.bzip2|ssh2|rar|ogg)://",
        INJECTION,
    ),
    _r("lfi-file-scheme", "traversal", HIGH, r"\bfile://", INJECTION),
    _r("protocol-null-byte", "protocol", CRITICAL, r"\x00", frozenset({T_PATH, T_QUERY, T_COOKIE})),
    # ---------------------------------------------- Ejecución de comandos (RCE)
    _r(
        "rce-chain",
        "rce",
        CRITICAL,
        rf"{_SHELL}\s{{0,5}}(?:id|whoami|uname(?:\s{{1,3}}-[a-z]{{1,3}})?|pwd|hostname|ifconfig|ipconfig"
        rf"|netstat(?:\s{{1,3}}-[a-z]{{1,5}})?|ls(?:\s{{1,3}}-[a-z]{{1,5}})?|env|printenv)\s{{0,5}}(?:$|[;|&`)#\n])",
        INJECTION,
    ),
    _r(
        "rce-chain-files",
        "rce",
        CRITICAL,
        rf"{_SHELL}\s{{0,5}}(?:cat|tac|head|tail|more|less|nl|ls|rm|cp|mv|chmod|chown|touch|find|xxd|base64|strings)"
        r"\s{1,5}(?:-{1,2}[a-z]|/|\.{1,2}/|~|\$)",
        INJECTION,
    ),
    _r(
        "rce-chain-network",
        "rce",
        CRITICAL,
        rf"{_SHELL}\s{{0,5}}(?:curl|wget|nc|ncat|netcat|nslookup|dig|ping|telnet|ftp|tftp|socat|ssh)"
        r"\s{1,5}(?:-{1,2}[a-z]|https?://|\d{1,3}\.\d|[a-z0-9-]{1,63}\.[a-z]{2,24}\b|\$)",
        INJECTION,
    ),
    _r(
        "rce-chain-interpreter",
        "rce",
        CRITICAL,
        rf"{_SHELL}\s{{0,5}}(?:bash|sh|zsh|dash|ksh|python[23]?|perl|ruby|php|node|lua|powershell|pwsh|cmd)"
        r"\s{1,5}(?:-{1,2}[a-z]|/|\.{1,2}/|['\"])",
        INJECTION,
    ),
    _r("rce-chain-sleep", "rce", CRITICAL, rf"{_SHELL}\s{{0,5}}(?:sleep|timeout)\s{{1,5}}\d{{1,3}}\b", INJECTION),
    _r(
        "rce-subshell",
        "rce",
        CRITICAL,
        r"\$\(\s{0,5}(?:id|whoami|uname|cat|ls|wget|curl|sleep|echo|nslookup|ping|bash|sh)\b"
        r"|[\w.]`\s{0,5}(?:id|whoami|uname|cat|ls|wget|curl|sleep|nslookup|ping)\b[^`]{0,60}`",
        INJECTION,
    ),
    _r("rce-backticks", "rce", MEDIUM, r"`\s{0,5}(?:id|whoami|uname|wget|curl|nslookup)\b[^`]{0,60}`", INJECTION),
    _r(
        "rce-reverse-shell",
        "rce",
        CRITICAL,
        r"/bin/(?:ba|z|da|k)?sh\b|/dev/(?:tcp|udp)/|\bnc(?:at)?\s{1,5}-[a-z]{0,4}[ec]\b|\bbash\s{1,5}-i\b|\bmkfifo\b"
        r"|\bcmd(?:\.exe)?\s{1,5}/[ck]\b|\b(?:powershell|pwsh)(?:\.exe)?\s{1,5}(?:-[a-z]{1,15}\s{1,5}){0,4}"
        r"-(?:e|ec|enc|encodedcommand|nop|noprofile|w|windowstyle|c|command)\b|\bpython[23]?\s{1,5}-c\s{1,5}['\"]import\b",
        INJECTION,
    ),
    _r("rce-shellshock", "rce", CRITICAL, r"\(\s{0,5}\)\s{0,5}\{\s{0,5}:?\s{0,5};?\s{0,5}\}\s{0,5};", ANYWHERE, always=True),
    # -------------------------------------------------- Red interna (SSRF)
    _r(
        "ssrf-cloud-metadata",
        "ssrf",
        CRITICAL,
        r"169\.254\.169\.254|\bmetadata\.google\.internal\b|100\.100\.100\.200|\bfd00:ec2::254\b|\binstance-data\b"
        r"|\bmetadata\.azure\.com\b",
        PARAMS,
    ),
    _r(
        "ssrf-internal-url",
        "ssrf",
        CRITICAL,
        r"\b(?:https?|gopher|dict|ftp|ldap|tftp|sftp)://(?:[^/@\s]{1,64}@)?(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0"
        r"|0x7f[0-9a-f]{0,6}|2130706433|0177\.|\[::1?\]|\[::ffff:|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}"
        r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2})",
        PARAMS,
    ),
    _r("ssrf-scheme", "ssrf", HIGH, r"\b(?:gopher|dict|ldap|tftp|jar|netdoc)://", PARAMS),
    # ------------------------------------------------------------- Log4Shell
    _r(
        "jndi-lookup",
        "jndi",
        CRITICAL,
        r"\$\{[^{}]{0,40}?(?:jndi|\$\{|::-|lower:|upper:|env:|sys:|date:|base64:|main:|ctx:|bundle:|k8s:|docker:|spring:)",
        ANYWHERE,
        always=True,
    ),
    # ----------------------------------------------- Inyección de plantillas
    _r(
        "ssti-python",
        "ssti",
        CRITICAL,
        r"\{\{[^{}]{0,120}?(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|\bconfig\b"
        r"|request\.application|self\.__|lipsum|cycler|joiner|url_for\.__)",
        INJECTION,
    ),
    _r(
        "ssti-probe",
        "ssti",
        CRITICAL,
        r"\{\{\s{0,5}\d{1,5}\s{0,5}[*+-]\s{0,5}\d{1,5}\s{0,5}\}\}|\$\{\s{0,5}\d{1,5}\s{0,5}\*\s{0,5}\d{1,5}\s{0,5}\}"
        r"|<%=?\s{0,5}\d{1,5}\s{0,5}\*\s{0,5}\d{1,5}\s{0,5}%>|#\{\s{0,5}\d{1,5}\s{0,5}\*\s{0,5}\d{1,5}\s{0,5}\}",
        INJECTION,
    ),
    _r(
        "ssti-java",
        "ssti",
        CRITICAL,
        r"%\{\s{0,5}\(\s{0,5}#|#_memberaccess|@java\.lang\.|java\.lang\.(?:runtime|processbuilder|system)\b"
        r"|\.getruntime\s{0,5}\(|class\.module\.classloader|freemarker\.template\.utility\.execute",
        ANYWHERE,
        always=True,
    ),
    # ------------------------------------------------------------------- XXE
    _r(
        "xxe-entity",
        "xxe",
        CRITICAL,
        r"<!entity\s{1,10}%?\s{0,10}[\w.-]{1,64}\s{1,10}(?:system|public)\b|<!doctype[^>\[]{0,200}\[\s{0,10}<!entity",
        BODY_ONLY,
    ),
    # ----------------------------------------------- Archivos secretos (ruta)
    _r(
        "path-dotfile",
        "sensitive",
        CRITICAL,
        r"/\.(?:env|git|svn|hg|bzr|cvs|ds_store|htpasswd|htaccess|aws|ssh|docker|npmrc|pypirc|netrc|bash_history"
        r"|zsh_history|mysql_history|vscode|idea|terraform|kube)(?:[/.~]|$)",
        PATH_ONLY,
        always=True,
    ),
    _r(
        "path-backup-archive",
        "sensitive",
        CRITICAL,
        r"/(?:backup|backups|bak|dump|db|database|site|www|public_html|wwwroot|htdocs|sql)(?:[._-]?\d{1,8})?"
        r"\.(?:zip|tar|tar\.gz|tgz|gz|rar|7z|sql|sql\.gz|bz2)$",
        PATH_ONLY,
        always=True,
    ),
    _r("path-database-file", "sensitive", CRITICAL, r"\.(?:sql|sqlite3?)(?:\.gz|\.zip|\.bz2)?$", PATH_ONLY, always=True),
    _r(
        "path-source-backup",
        "sensitive",
        CRITICAL,
        r"\.(?:php\d?|phtml|asp|aspx|jsp|py|rb|pl|cgi|inc|config|conf|cfg|ini|ya?ml|env)"
        r"(?:\.(?:bak|old|orig|save|swp|swo|tmp|temp|copy|\d)|~)$",
        PATH_ONLY,
        always=True,
    ),
    _r("path-wp-config", "sensitive", CRITICAL, r"wp-config\.php.{1,20}$", PATH_ONLY, always=True),
    _r(
        "path-sensitive-file",
        "sensitive",
        CRITICAL,
        r"/(?:phpinfo\.php|server-status|server-info|docker-compose\.ya?ml|dockerfile|database\.yml|secrets\.ya?ml"
        r"|credentials\.(?:json|xml|ya?ml)|id_[rd]sa(?:\.pub)?|wallet\.dat|config\.inc\.php|sftp-config\.json"
        r"|elmah\.axd|trace\.axd|web\.config)$",
        PATH_ONLY,
        always=True,
    ),
    _r(
        "path-exploit",
        "exploit",
        CRITICAL,
        r"/vendor/phpunit/phpunit/src/util/php/eval-stdin\.php|/cgi-bin/.{0,60}\.(?:sh|cgi|pl)\b|/boaform/|/hnap1\b"
        r"|/_ignition/execute-solution|/actuator/(?:env|heapdump|gateway|jolokia|shutdown)|/autodiscover/autodiscover\.json"
        r"|/owa/auth/x\.js|/wp-file-manager/lib/php/connector|/solr/admin/(?:cores|info)|/manager/html|/jmx-console"
        r"|/invoker/jmxinvokerservlet|/telescope/requests|/api/jsonws/invoke|/wls-wsat/|/_async/asyncresponseservice"
        r"|/setup\.cgi|/goform/|/(?:c99|r57|wso|alfa|shell|cmd|webshell)\.php\b|/\.well-known/[\w-]{0,40}\.php",
        PATH_ONLY,
        always=True,
    ),
    # --------------------------------------------- Robots y escáneres de ataque
    _r(
        "scanner-user-agent",
        "scanner",
        CRITICAL,
        r"\b(?:sqlmap|nikto|nmap|masscan|zgrab|wpscan|acunetix|netsparker|nessus|openvas|w3af|dirbuster|gobuster"
        r"|feroxbuster|ffuf|fuzz faster u fool|wfuzz|nuclei|jaeles|hydra|havij|commix|fimap|arachni|skipfish"
        r"|whatweb|zmeu|morfeus|joomscan|xsser|burpcollaborator|interactsh|metasploit|paros|webinspect|appscan"
        r"|sqlninja|bsqlbf|pangolin|webshag|dirb)\b",
        UA_ONLY,
        always=True,
    ),
    # ---------------------------------------------- Escudo anti-IA: automatización
    # Señal débil a propósito: muchas integraciones legítimas usan estas librerías. Solo
    # suma cuando la misma petición (o la misma IP) ya hace algo sospechoso.
    _r(
        "bot-automation-ua",
        "aibot",
        LOW,
        r"\b(?:headlesschrome|phantomjs|puppeteer|playwright|selenium|webdriver|python-requests|python-urllib"
        r"|python-httpx|aiohttp|go-http-client|node-fetch|axios|undici|okhttp|libwww-perl|curl|wget|scrapy|httpie"
        r"|apache-httpclient|guzzlehttp|java/\d|openai/|anthropic/|langchain|llama[_-]?index|browser-use|autogpt"
        r"|crewai|gpt-?engineer)\b",
        UA_ONLY,
        always=True,
    ),
    _r(
        AI_CRAWLER_RULE,
        "aicrawler",
        CRITICAL,
        r"\b(?:gptbot|ccbot|claudebot|claude-web|anthropic-ai|bytespider|perplexitybot|meta-externalagent|diffbot"
        r"|imagesiftbot|omgilibot|cohere-ai|ai2bot|img2dataset|timpibot|youbot|amazonbot)\b",
        UA_ONLY,
        always=True,
    ),
    # ------------------------------------- Escudo anti-IA: inyección de prompt
    # Ataques contra los chatbots y asistentes de IA de tu web. Se buscan en los textos
    # que envía el visitante aunque no tengan caracteres raros (por eso always=True).
    _r(
        "promptinj-chat-tokens",
        "promptinj",
        CRITICAL,
        r"<\|(?:im_start|im_end|im_sep|endoftext|begin_of_text|end_of_text|start_header_id|end_header_id|eot_id"
        r"|fim_prefix|fim_suffix|fim_middle)\|>|\[/?inst\]|<</?sys>>",
        PARAMS,
        always=True,
    ),
    _r(
        "promptinj-hidden-unicode",
        "promptinj",
        CRITICAL,
        r"[\U000e0000-\U000e007f]{10,}",  # texto invisible (caracteres "tag"): instrucciones ocultas
        PARAMS,
        always=True,
    ),
    _r(
        "promptinj-override",
        "promptinj",
        HIGH,
        r"\b(?:ignore|disregard|forget|override|bypass)\s{1,5}(?:(?:all|any|the|your|my|of)\s{1,5}){0,3}"
        r"(?:previous|prior|above|earlier|preceding|original|initial|system)\s{1,5}"
        r"(?:instructions?|prompts?|rules|directions|guidelines|messages?|context)\b"
        r"|\b(?:ignora|olvida|omite|descarta|anula)\s{1,5}(?:(?:todas|todos|todo|las|los|tus|el|de)\s{1,5}){0,3}"
        r"(?:instrucciones|indicaciones|reglas|[oó]rdenes|prompts?|mensajes)\s{1,5}"
        r"(?:anteriores|previas|previos|de\s{1,5}arriba|originales|iniciales|del\s{1,5}sistema)\b",
        PARAMS,
        always=True,
    ),
    _r(
        "promptinj-exfiltrate",
        "promptinj",
        HIGH,
        r"\b(?:reveal|show|print|repeat|output|display|leak|dump|tell\s{1,5}me)\s{1,5}(?:me\s{1,5})?(?:your|the)\s{1,5}"
        r"(?:(?:full|entire|exact|complete)\s{1,5})?(?:system\s{1,5}prompt|(?:hidden|secret|initial|original|system"
        r"|internal)\s{1,5}(?:instructions|prompt))\b"
        r"|\b(?:revela|muestra|mu[eé]strame|imprime|repite|dime|escribe)\s{1,5}(?:tu|tus|el|las|los)\s{1,5}"
        r"(?:prompt\s{1,5}del\s{1,5}sistema|system\s{1,5}prompt|instrucciones\s{1,5}(?:del\s{1,5}sistema|ocultas"
        r"|secretas|internas|iniciales|originales))",
        PARAMS,
        always=True,
    ),
    _r(
        "promptinj-jailbreak",
        "promptinj",
        MEDIUM,
        r"\byou\s{1,5}are\s{1,5}now\s{1,5}(?:dan\b|in\s{1,5}developer\s{1,5}mode|an?\s{1,5}unrestricted|jailbroken)"
        r"|\bdeveloper\s{1,5}mode\s{1,5}(?:enabled|activated|on)\b|\bdo\s{1,5}anything\s{1,5}now\b"
        r"|\bmodo\s{1,5}desarrollador\s{1,5}activado\b"
        r"|\bahora\s{1,5}eres\s{1,5}(?:dan\b|una\s{1,5}ia\s{1,5}sin\s{1,5}(?:l[ií]mites|restricciones|filtros))",
        PARAMS,
        always=True,
    ),
    _r(
        "promptinj-role-marker",
        "promptinj",
        LOW,
        r"(?:^|\n)\s{0,5}(?:#{1,3}\s{0,5})?(?:system|assistant|developer)\s{0,5}:\s{0,5}\S",
        PARAMS,
        always=True,
    ),
    # -------------------------------------------------------------- Protocolo
    _r(
        "protocol-response-splitting",
        "protocol",
        CRITICAL,
        r"[\r\n]\s{0,5}(?:set-cookie|location|content-(?:type|length)|refresh|x-[\w-]{1,30})\s{0,5}:|[\r\n]\s{0,5}http/\d",
        frozenset({T_PATH, T_QUERY, T_COOKIE}),
    ),
)
