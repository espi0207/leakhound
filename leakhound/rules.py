"""Reglas para reconocer secretos.

Casi todas buscan formatos concretos (un token de GitHub siempre empieza por ghp_ y
tiene 36 caracteres más), que dan muy pocos falsos positivos. Las genéricas, las de
`password = "..."`, necesitan más filtros para no saltar con cualquier cosa: el valor
tiene que parecer aleatorio (entropía alta), no puede ser un ejemplo de documentación
("changeme", "your-token"), ni un nombre de variable, ni "foo:bar" en base64.
"""

from __future__ import annotations

import base64
import fnmatch
import math
import re
from collections import Counter
from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return {1: "BAJA", 2: "MEDIA", 3: "ALTA", 4: "CRÍTICA"}[self.value]


# Valores de ejemplo que aparecen en documentación y plantillas.
PLACEHOLDERS = (
    "example", "xxxx", "changeme", "change_me", "your_", "your-", "${", "{{",
    "dummy", "placeholder", "password", "passwd", "contraseña", "...", "…", "put your unique",
)  # fmt: skip
# <tu-clave-aquí> o {db_password}: el hueco de una plantilla. Un "<" o unas llaves sueltas no
# bastan: las contraseñas generadas llevan símbolos, y antes "k9<3Jd8#mQz" se daba por ejemplo.
TEMPLATE_SLOT = re.compile(r"<[^<>]{2,}>|\{\s*[A-Za-z_][\w.\[\]'\"(), :+*/-]*\}")

# Dice dónde está el secreto (Vault, 1Password, AWS, Docker...), que es justo lo que hay que hacer.
REFERENCE = re.compile(r"(?:vault:|ref\+|op://|arn:aws:|projects/[^/]+/secrets/|/run/secrets/)", re.IGNORECASE)


def entropy(text: str) -> float:
    """Entropía de Shannon en bits por carácter. Una palabra ronda 2-3; un token aleatorio, 4 o más."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    if any(p in low for p in PLACEHOLDERS) or len(set(value)) <= 3 or REFERENCE.match(value):
        return True
    # {variable} de un f-string o <hueco> de una plantilla: es código o documentación, no un secreto
    return bool(TEMPLATE_SLOT.search(value))


def looks_like_identifier(value: str) -> bool:
    """Palabras pegadas ("NonExpressionParenEnd", "getHTTPResponse"), no algo aleatorio."""
    words = []
    for part in re.split(r"[_.:-]+", value.strip("?$#@!_-.:*")):
        pieces = re.findall(r"[A-Z]{2,}(?![a-z])|[A-Z]?[a-z]+|\d+|.", part)
        if "".join(pieces) != part:
            return False
        words += pieces
    if not words or not all(w.isalpha() for w in words):
        return False
    # Palabras "de verdad": 3 letras o más y con alguna vocal (salvo siglas como JSX).
    # Un texto aleatorio sale troceado en pedazos cortos y sin vocales, así que tienen
    # que ser al menos dos y cubrir casi todo el texto (el "In" de "InterpolationInJSX"
    # se perdona).
    real = [w for w in words if len(w) >= 3 and (w.isupper() or re.search("[aeiouAEIOU]", w))]
    covered = sum(len(w) for w in real) / sum(len(w) for w in words)
    return len(real) >= 2 and covered >= 0.85


def decodes_to_something_trivial(value: str) -> bool:
    """Base64 de algo que no es un secreto: "Zm9vOmJhcg==" es "foo:bar".

    En las pruebas y la documentación es muy típico poner credenciales de mentira
    codificadas en base64 (el formato de la autenticación Basic).
    """
    if len(value) < 8 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value):
        return False
    try:
        text = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    return text.isprintable() and (looks_like_placeholder(text) or entropy(text) < 3.0)


def is_fake(value: str) -> bool:
    return looks_like_placeholder(value) or looks_like_identifier(value) or decodes_to_something_trivial(value)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    pattern: re.Pattern
    min_entropy: float = 0.0  # solo para las reglas genéricas
    # Dónde buscar pistas de que es un ejemplo: "" (no se mira), "secret" (solo en el
    # valor), "userinfo" (en el usuario y la contraseña de una URL) o "line" (en la línea).
    fake_check: str = ""
    files: tuple[str, ...] = ()  # si no está vacío, la regla solo se aplica a estos archivos
    needle: str = ""  # texto que tiene que estar en la línea para que merezca la pena buscar

    def applies_to(self, path: str) -> bool:
        name = path.rsplit("/", 1)[-1]
        return not self.files or any(fnmatch.fnmatch(name, pattern) for pattern in self.files)

    def find(self, line: str):
        """Devuelve (columna, secreto) por cada coincidencia válida en la línea."""
        if self.needle and self.needle not in line:
            return
        for m in self.pattern.finditer(line):
            # Si la regla tiene un grupo, el secreto es el grupo; si no, toda la coincidencia.
            secret = m.group(m.lastindex or 0)
            if self.fake_check == "secret" and is_fake(secret):
                continue
            if self.fake_check == "userinfo" and (is_fake(secret) or looks_like_placeholder(f"{m.group(1)}:{secret}")):
                continue
            if self.fake_check == "line" and looks_like_placeholder(line):
                continue
            if self.min_entropy and entropy(secret) < self.min_entropy:
                continue
            yield m.start(m.lastindex or 0) + 1, secret


def _rule(id, title, severity, regex, flags=0, **kw) -> Rule:
    return Rule(id, title, severity, re.compile(regex, flags), **kw)


# Nombres de variable que suelen guardar un secreto, con lo que lleven delante:
# DB_PASSWORD, dbPassword, SECRET_KEY, stripe_api_key...
# Los topes ({0,64}, {8,2048}...) no sobran: sin ellos, una línea larguísima hecha a propósito cuelga el análisis.
SECRET_NAME = (
    r"\b[\w.-]{0,64}?(?:password|passwd|pwd|secret|secret_?key|api_?key|apikey|"
    r"auth_?token|access_?token|refresh_?token|client_?secret|token)\b"
)
# Nombres que solo pueden ser la contraseña de un servicio: los de las imágenes de Docker, Django, Terraform...
# Con ellos no hace falta que el valor parezca aleatorio, y así se ven las que inventa una persona ("Tardor-2026x").
SERVICE_PASSWORD_NAME = (
    r"(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,24}_){0,3}?(?:(?:mysql|mariadb|postgres|pg|mssql|sa|sql|redis|rabbitmq|mongo|db|database|smtp|"
    r"mail|email|email_host|ldap|bind|admin|administrator|administrator_login|root|ftp|ssh|sftp|vpn|wifi|"
    r"initdb_root|default)_?(?:password|passwd|pass|pwd))"
)
# Con al menos una letra y un número, y sin nada que huela a código, a una plantilla o a una ruta.
HUMAN_PASSWORD = r"(?=[^\s\"']{0,63}[A-Za-z])(?=[^\s\"']{0,63}\d)[^\s\"'$%{}<>()\[\]`,;\\/]{8,64}"
# Archivos de configuración, donde los valores van muchas veces sin comillas.
CONFIG_FILES = (
    ".env", ".env.*", "*.env", "*.ini", "*.cfg", "*.conf", "*.properties", "*.yml", "*.yaml",
    ".npmrc", ".pypirc", "*.tfvars",
)  # fmt: skip


RULES = [
    _rule(
        "private-key",
        "Clave privada",
        Severity.CRITICAL,
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----|^PuTTY-User-Key-File-[23]:",
        fake_check="line",  # "-----BEGIN PRIVATE KEY-----\\nXXXX..." en la documentación
    ),
    _rule(
        "aws-access-key-id",
        "ID de clave de acceso de AWS",
        Severity.HIGH,
        r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b",
        fake_check="secret",  # AKIAIOSFODNN7EXAMPLE sale en toda la documentación de AWS
    ),
    _rule(
        "aws-secret-access-key",
        "Clave secreta de AWS",
        Severity.CRITICAL,
        r"aws_?secret_?(?:access_?)?key\s*[:=]\s*[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])",
        re.IGNORECASE,
        fake_check="secret",
    ),
    _rule("github-token", "Token de GitHub", Severity.CRITICAL, r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"),
    _rule(
        "github-fine-grained-token",
        "Token de GitHub (fine-grained)",
        Severity.CRITICAL,
        r"\b(github_pat_[A-Za-z0-9_]{82})\b",
    ),
    # glpat- personal, glrt- de runner, gldt- de despliegue, glptt- de pipeline, glcbt- de CI...
    _rule(
        "gitlab-token", "Token de GitLab", Severity.CRITICAL, r"\b(gl(?:pat|rt|dt|ptt|cbt|ft|oas)-[A-Za-z0-9_-]{20,})\b"
    ),
    _rule(
        "slack-token", "Token de Slack", Severity.HIGH, r"\b(xox[abprse]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{20,})\b"
    ),
    _rule(
        "slack-webhook",
        "Webhook de Slack",
        Severity.MEDIUM,
        r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)",
    ),
    _rule(
        "discord-webhook",
        "Webhook de Discord",
        Severity.MEDIUM,
        r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+)",
    ),
    _rule(
        "telegram-bot-token",
        "Token de bot de Telegram",
        Severity.HIGH,
        r"\b([0-9]{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])",
    ),
    _rule("stripe-secret-key", "Clave secreta de Stripe", Severity.CRITICAL, r"\b((?:sk|rk)_live_[A-Za-z0-9]{24,})\b"),
    _rule("google-api-key", "Clave de API de Google", Severity.HIGH, r"\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"),
    _rule(
        "sendgrid-api-key",
        "Clave de API de SendGrid",
        Severity.HIGH,
        r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])",
    ),
    _rule("npm-token", "Token de npm", Severity.HIGH, r"\b(npm_[A-Za-z0-9]{36})\b"),
    _rule("pypi-token", "Token de PyPI", Severity.HIGH, r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})"),
    _rule(
        "openai-api-key",
        "Clave de API de OpenAI",
        Severity.HIGH,
        r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})",
    ),
    _rule(
        "anthropic-api-key",
        "Clave de API de Anthropic",
        Severity.HIGH,
        r"\b(sk-ant-(?:api|admin)\d\d-[A-Za-z0-9_-]{80,})",
    ),
    _rule("huggingface-token", "Token de Hugging Face", Severity.HIGH, r"\b(hf_[A-Za-z0-9]{34,40})\b"),
    _rule("digitalocean-token", "Token de DigitalOcean", Severity.CRITICAL, r"\b(do[opr]_v1_[a-f0-9]{64})\b"),
    _rule("docker-hub-token", "Token de Docker Hub", Severity.HIGH, r"\b(dckr_pat_[A-Za-z0-9_-]{27,})"),
    _rule("shopify-token", "Token de Shopify", Severity.HIGH, r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
    _rule("stripe-webhook-secret", "Secreto de webhook de Stripe", Severity.HIGH, r"\b(whsec_[A-Za-z0-9+/]{32,})"),
    _rule("mailgun-api-key", "Clave de API de Mailgun", Severity.HIGH, r"\b(key-[0-9a-f]{32})\b"),
    _rule("twilio-api-key", "Clave de API de Twilio", Severity.HIGH, r"\b(SK[0-9a-f]{32})\b"),
    _rule(
        "google-oauth-secret",
        "Secreto de cliente OAuth de Google",
        Severity.HIGH,
        r"\b(GOCSPX-[A-Za-z0-9_-]{28})(?![A-Za-z0-9_-])",
    ),
    _rule(
        "azure-storage-key",
        "Clave de cuenta de almacenamiento de Azure",
        Severity.CRITICAL,
        r"AccountKey=([A-Za-z0-9+/]{86}==)",
        needle="AccountKey=",
    ),
    _rule(
        "azure-client-secret",
        "Secreto de aplicación de Azure (Entra ID)",
        Severity.HIGH,
        r"(?<![A-Za-z0-9_~.-])([A-Za-z0-9_~.-]{3}\dQ~[A-Za-z0-9_~.-]{31,34})(?![A-Za-z0-9_~.-])",
        needle="Q~",
    ),
    _rule("databricks-token", "Token de Databricks", Severity.HIGH, r"\b(dapi[a-f0-9]{32}(?:-\d)?)\b"),
    _rule("new-relic-key", "Clave de API de New Relic", Severity.HIGH, r"\b(NRAK-[A-Z0-9]{27})\b"),
    _rule(
        "grafana-token",
        "Token de Grafana",
        Severity.HIGH,
        r"\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}|glc_[A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9+/=])",
    ),
    _rule("postman-api-key", "Clave de API de Postman", Severity.HIGH, r"\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b"),
    _rule(
        "age-secret-key",
        "Clave privada de age",
        Severity.CRITICAL,
        r"\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b",
    ),
    _rule(
        "tailscale-key",
        "Clave de Tailscale",
        Severity.CRITICAL,  # con una clave de autenticación se mete un equipo en la red privada
        r"\b(tskey-(?:auth|api|client|scim|webhook)-[A-Za-z0-9]{6,}-[A-Za-z0-9]{20,})\b",
        needle="tskey-",
    ),
    _rule(
        "vault-token", "Token de HashiCorp Vault", Severity.CRITICAL, r"\b(hv[sbr]\.[A-Za-z0-9_-]{90,})", needle="hv"
    ),
    _rule("sentry-token", "Token de Sentry", Severity.HIGH, r"\b(sntry[su]_[A-Za-z0-9+/=_-]{40,})", needle="sntry"),
    _rule(
        "linear-api-key", "Clave de API de Linear", Severity.HIGH, r"\b(lin_api_[A-Za-z0-9]{40})\b", needle="lin_api_"
    ),
    _rule("notion-token", "Token de Notion", Severity.HIGH, r"\b(ntn_[A-Za-z0-9]{40,})\b", needle="ntn_"),
    _rule("groq-api-key", "Clave de API de Groq", Severity.HIGH, r"\b(gsk_[A-Za-z0-9]{52})\b", needle="gsk_"),
    _rule("xai-api-key", "Clave de API de xAI", Severity.HIGH, r"\b(xai-[A-Za-z0-9]{80})\b", needle="xai-"),
    _rule("replicate-token", "Token de Replicate", Severity.HIGH, r"\b(r8_[A-Za-z0-9]{37})\b", needle="r8_"),
    _rule("heroku-token", "Token de Heroku", Severity.HIGH, r"\b(HRKU-[A-Za-z0-9_-]{58,})", needle="HRKU-"),
    _rule(
        "doppler-token",
        "Token de Doppler",
        Severity.CRITICAL,  # Doppler guarda los secretos de todo el proyecto
        r"\b(dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9]{40,44})\b",
        needle="dp.",
    ),
    _rule("figma-token", "Token de Figma", Severity.MEDIUM, r"\b(figd_[A-Za-z0-9_-]{40,})", needle="figd_"),
    _rule("pulumi-token", "Token de Pulumi", Severity.HIGH, r"\b(pul-[a-f0-9]{40})\b", needle="pul-"),
    _rule(
        "wireguard-private-key",
        "Clave privada de WireGuard",
        Severity.CRITICAL,
        r"^\s*(?:PrivateKey|PresharedKey)\s*=\s*([A-Za-z0-9+/]{43}=)\s*$",
        needle="Key",
    ),
    _rule(
        "authorization-header",
        "Token en una cabecera Authorization",
        Severity.HIGH,
        # "Authorization": "Bearer abc..." en el código, o curl -H 'Authorization: Bearer abc...' en un script
        r"\bAuthorization[\"']?\s*[:=]\s*[\"']?\s*(?:Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{16,})",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=3.5,
    ),
    _rule(
        "cli-password",
        "Contraseña en una línea de órdenes",
        Severity.HIGH,
        # mysqldump --password=..., sshpass -p ...: quedan en el script y, al ejecutarse, a la vista en `ps`
        r"(?:--password|--passwd|\bsshpass\s+-p)(?:=|\s+)[\"']?([^\s\"'$%`<{-][^\s\"']{5,})"
        # Con tope de 200 caracteres: sin él, una línea con miles de "curl" atascaba el análisis.
        # mysql -u root -pCLAVE (pegada: con un espacio la pregunta) y curl -u usuario:CLAVE
        r"|\bmysql(?:dump|admin|import)?\s(?:[^\n|;&]{0,200}?\s)?-p[\"']?([^\s\"'$%`<{][^\s\"'$`]{5,})"
        r"|\bcurl\s(?:[^\n|;]{0,200}?\s)?(?:-u|--user)[\s=]{1,4}[\"']?[^\s:\"'$]+:([^\s\"'$%`<{][^\s\"'$`]{5,})",
        fake_check="secret",
        min_entropy=3.0,
    ),
    _rule(
        "password-hash",
        "Hash de contraseña (se puede intentar romper sin conexión)",
        Severity.LOW,  # no sirve para entrar tal cual, pero una contraseña débil sale en minutos
        # bcrypt ($2b$12$...), sha512crypt y sha256crypt ($6$, $5$, los de /etc/shadow) y yescrypt ($y$)
        r"(\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}"
        r"|\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}"  # el de .htpasswd de Apache
        r"|\$[56]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43,86}"
        r"|\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{1,64}\$[./A-Za-z0-9]{43})(?![./A-Za-z0-9])",
        needle="$",
    ),
    _rule(
        "connection-string-password",
        "Contraseña en una cadena de conexión",
        Severity.HIGH,
        # las de .NET y ODBC: Server=...;User Id=...;Password=...;
        r"\b(?:Server|Data Source|Host|Address)\s*=[^;\"'\n]{1,500};[^\"'\n]{0,1000}?"
        r"\b(?:Password|Pwd)\s*=\s*([^;\"'`\s]{4,})",
        re.IGNORECASE,
        fake_check="secret",
    ),
    _rule(
        "url-query-password",
        "Contraseña en los parámetros de una URL",
        Severity.MEDIUM,
        r"[?&;](?:password|passwd|pwd)=([^&;\s\"'`#]{4,})",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=2.5,
    ),
    _rule(
        "xml-secret",
        "Posible contraseña o clave en un XML",
        Severity.MEDIUM,
        r"<(\w*(?:password|passwd|secret|api_?key|token)\w*)>([^<\s]{8,})</\1>",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=3.5,
        needle="</",
    ),
    _rule(
        "netrc-password",
        "Contraseña en .netrc",
        Severity.HIGH,
        r"\bpassword\s+(\S{4,})",
        fake_check="secret",
        files=(".netrc", "_netrc"),
    ),
    _rule(
        "pgpass-password",
        "Contraseña en .pgpass (PostgreSQL)",
        Severity.HIGH,
        r"^[^#:\s][^:\s]*:(?:\d+|\*):[^:\s]+:[^:\s]+:(\S{4,})\s*$",
        fake_check="secret",
        files=(".pgpass", "pgpass.conf"),
    ),
    _rule(
        "unattend-password",
        "Contraseña en una instalación desatendida de Windows",
        Severity.HIGH,  # aunque ponga PlainText=false: eso es solo base64
        r"<Value>([^<\s*]{4,})</Value>",
        re.IGNORECASE,
        files=("unattend*.xml", "autounattend*.xml", "sysprep*.xml"),
    ),
    _rule(
        "jwt",
        "JSON Web Token",
        Severity.MEDIUM,
        r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})",
    ),
    _rule(
        "url-password",
        "Contraseña dentro de una URL",
        Severity.HIGH,
        # usuario vacío vale (redis://:clave@host); el esquema, como mucho 32 caracteres
        r"\b[a-z][a-z0-9+.-]{0,31}://([^/\s:@\"']*):([^/\s:@\"']{4,})@[^\s/\"']+",
        re.IGNORECASE,
        fake_check="userinfo",  # "your-name:abc123@..." en un README (el host no cuenta: password-db.internal)
        needle="://",
        min_entropy=2.5,
    ),
    # Los secretos de WordPress y de PHP, en un define(). Las claves de las sesiones
    # (AUTH_KEY, NONCE_SALT...) llevan espacios y símbolos; con ellas se falsifica la cookie del administrador.
    _rule(
        "php-define",
        "Contraseña o clave en un define() de PHP",
        Severity.HIGH,
        r"\bdefine\s*\(\s*[\"']\w*(?:PASSWORD|PASSWD|PWD|PASS|SECRET|API_?KEY|TOKEN|AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|"
        r"_SALT)\w*[\"']\s*,\s*(?:\"([^\"\n]{6,})\"|'([^'\n]{6,})')",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=2.5,
        needle="define",
    ),
    _rule(
        "db-connect-password",
        "Contraseña de la base de datos en el código",
        Severity.HIGH,
        # mysqli_connect(servidor, usuario, clave) y new PDO(dsn, usuario, clave)
        r"(?:\bmysqli?_connect|\bnew\s+(?:mysqli|PDO))\s*\(\s*(?:[\"'][^\"'\n]{0,500}[\"']|[^,\"'\n]{1,500}),\s*"
        r"(?:[\"'][^\"'\n]{0,500}[\"']|[^,\"'\n]{1,500}),\s*[\"']([^\"'\n]{4,})[\"']",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=1.5,
    ),
    _rule(
        "powershell-securestring",
        "Contraseña en claro en un script de PowerShell",
        Severity.HIGH,
        r"ConvertTo-SecureString\s+(?:-(?:String|AsPlainText|Force)\s+)*[\"']([^\"'\n$]{4,})[\"'][^\n]*?(?:-AsPlainText|-Force|$)",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=1.5,
    ),
    _rule(
        "windows-net-user",
        "Contraseña en un «net user»",
        Severity.HIGH,
        r"\bnet\s+user\s+[\"']?[\w.@-]+[\"']?\s+[\"']?([^\s\"'/*<%$][^\s\"']{3,})[\"']?(?=\s|$)",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=2.0,
    ),
    _rule(
        "cisco-password",
        "Contraseña en una configuración de Cisco",
        Severity.HIGH,
        # en claro (sin número o con un 0) y las de tipo 7, que se descifran al momento
        r"^\s*(?:username\s+\S+\s+(?:privilege\s+\d+\s+)?|enable\s+)(?:password|secret)\s+"
        r"(?:0\s+([^\s\"']{4,})|7\s+([0-9A-Fa-f]{6,})|(?![0-9]\s)([^\s\"'=:]{4,}))\s*$",
        fake_check="secret",
        min_entropy=1.5,
    ),
    _rule("openrouter-api-key", "Clave de API de OpenRouter", Severity.HIGH, r"\b(sk-or-v1-[a-f0-9]{64})\b"),
    _rule("perplexity-api-key", "Clave de API de Perplexity", Severity.HIGH, r"\b(pplx-[A-Za-z0-9]{48})\b"),
    _rule(
        "supabase-token", "Clave de Supabase", Severity.CRITICAL, r"\b(sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{20,})\b"
    ),
    _rule("netlify-token", "Token de Netlify", Severity.HIGH, r"\b(nfp_[A-Za-z0-9]{36,})\b"),
    _rule("atlassian-token", "Token de Atlassian (Jira, Confluence)", Severity.HIGH, r"\b(ATATT3[A-Za-z0-9_=-]{100,})"),
    _rule("airtable-token", "Token de Airtable", Severity.HIGH, r"\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b"),
    _rule("brevo-api-key", "Clave de API de Brevo", Severity.HIGH, r"\b(xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16})\b"),
    _rule("mailchimp-api-key", "Clave de API de Mailchimp", Severity.HIGH, r"\b([a-f0-9]{32}-us\d{1,2})\b"),
    _rule("rubygems-token", "Token de RubyGems", Severity.HIGH, r"\b(rubygems_[a-f0-9]{48})\b"),
    _rule(
        "planetscale-token",
        "Contraseña o token de PlanetScale",
        Severity.HIGH,
        r"\b(pscale_(?:tkn|pw|oauth)_[\w.=-]{32,})",
    ),
    _rule(
        "terraform-cloud-token",
        "Token de Terraform Cloud",
        Severity.CRITICAL,
        r"\b([A-Za-z0-9]{14}\.atlasv1\.[\w=-]{60,})",
    ),
    _rule(
        "discord-bot-token",
        "Token de bot de Discord",
        Severity.CRITICAL,
        r"(?<![\w.-])([MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40})(?![\w.-])",
    ),
    _rule(
        "generic-secret",
        "Posible contraseña o clave en el código",
        Severity.MEDIUM,
        # (la barra, por los cuadernos de Jupyter y el código metido en un JSON: "clave = \\"...\\"")
        SECRET_NAME + r"\\?[\"']?\s*[:=]\s*\\?[\"']([^\"'\s]{8,}?)\\?[\"']",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=3.5,
    ),
    _rule(
        "generic-secret-config",
        "Posible contraseña o clave en la configuración",
        Severity.MEDIUM,
        SECRET_NAME + r"\s*[:=]\s*([^\s\"'#]{8,2048})\s*(?:#.*)?$",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=3.5,
        files=CONFIG_FILES,
    ),
    _rule(
        "service-password",
        "Contraseña de un servicio en el código",
        Severity.MEDIUM,
        # "db_password": "...", y también "MYSQL_PASSWORD=..." entero entre comillas (docker run -e)
        SERVICE_PASSWORD_NAME + r"(?:\\?[\"']?\s*[:=]\s*\\?[\"'](" + HUMAN_PASSWORD + r")\\?[\"']"
        r"|=(" + HUMAN_PASSWORD + r")[\"'])",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=2.5,
    ),
    _rule(
        "service-password-config",
        "Contraseña de un servicio en la configuración",
        Severity.MEDIUM,
        SERVICE_PASSWORD_NAME + r"\s*[:=]\s*(" + HUMAN_PASSWORD + r")\s*(?:#.*)?$",
        re.IGNORECASE,
        fake_check="secret",
        min_entropy=2.5,
        files=CONFIG_FILES,
    ),
]

RULES_BY_ID = {r.id: r for r in RULES}
