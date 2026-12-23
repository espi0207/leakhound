"""Contraseñas inventadas por una persona («Tardor-2026x»): no parecen aleatorias y la regla general no las veía."""

import time

import pytest

from leakhound.scanner import scan_line

CLAVE = "Tardor-" + "2026x"  # partida, para que leakhound no se avise a sí mismo


def reglas(line: str, path: str = "") -> list[str]:
    return [rule.id for rule, _, _ in scan_line(line, path)]


def secretos(line: str, path: str = "") -> list[str]:
    return [secret for _, _, secret in scan_line(line, path)]


@pytest.mark.parametrize(
    ("path", "line"),
    [
        ("docker-compose.yml", f"      MYSQL_ROOT_PASSWORD: {CLAVE}"),
        ("docker-compose.yml", f"      - POSTGRES_PASSWORD={CLAVE}"),
        ("compose.yaml", f'      MARIADB_PASSWORD: "{CLAVE}"  # la de producción'),
        (".env", f"DB_PASSWORD={CLAVE}"),
        (".env", f"export SMTP_PASS='{CLAVE}'"),
        ("main.tf", f'  admin_password = "{CLAVE}"'),
        ("main.tf", f'  administrator_login_password = "{CLAVE}"'),
        ("settings.py", f"EMAIL_HOST_PASSWORD = '{CLAVE}'"),
        ("config.json", f'"db_password": "{CLAVE}",'),
        ("run.sh", f'docker run -e "MSSQL_SA_PASSWORD={CLAVE}" mssql'),
    ],
)
def test_contrasena_de_un_servicio(path, line):
    assert secretos(line, path) == [CLAVE]
    assert reglas(line, path)[0].startswith("service-password")


@pytest.mark.parametrize(
    ("path", "line"),
    [
        ("docker-compose.yml", "      MYSQL_ROOT_PASSWORD: ${DB_PASS:-nada2026}"),
        ("docker-compose.yml", "      POSTGRES_PASSWORD_FILE: /run/secrets/db-1"),
        ("docker-compose.yml", "      POSTGRES_PASSWORD: postgres"),
        ("docker-compose.yml", "      POSTGRES_PASSWORD: changeme123"),
        (".env", "DB_PASSWORD="),
        ("settings.py", "DB_PASSWORD = config.db1.password2"),
        ("settings.py", 'DB_PASSWORD = os.environ["DB_PASSWORD_1"]'),
        ("main.tf", "  admin_password = var.admin_password_2"),
        ("main.tf", '  admin_password = "${random_password.db1.result}"'),
        ("app.js", 'label.db_password = "Escribe la clave 2"'),
        ("deploy.yml", "  DB_PASSWORD: ${{ secrets.DB_PASSWORD_2 }}"),
        ("values.yaml", "  dbPassword: vault:secret/data/db#clave1"),
    ],
)
def test_lo_que_no_es_una_contrasena_escrita(path, line):
    assert secretos(line, path) == []


def test_lo_que_ya_veia_la_regla_general_conserva_su_huella():
    """Si cambiara de regla, volvería a salir lo que alguien ya tiene en .leakhound-ignore."""
    aleatoria = "Kq7vLm2" + "ZpX9wRt4"
    assert reglas(f"DB_PASSWORD={aleatoria}", ".env") == ["generic-secret-config"]
    assert reglas(f'DB_PASSWORD = "{aleatoria}"', "a.py") == ["generic-secret"]


def test_pgpass():
    assert reglas(f"10.0.0.5:5432:nominas:ana:{CLAVE}", ".pgpass") == ["pgpass-password"]
    assert reglas(f"*:*:*:ana:{CLAVE}", "conf/pgpass.conf") == ["pgpass-password"]
    assert reglas("# host:puerto:base:usuario:clave-2026", ".pgpass") == []
    assert reglas("a:b:c:d:efgh1234", "notas.txt") == []


def test_htpasswd_de_apache():
    digest = "$apr1$" + "lqqwxyz1$" + "8Z0f1v1y2T3u4v5w6x7y8/"
    assert reglas(f"ana:{digest}", ".htpasswd") == ["password-hash"]


@pytest.mark.parametrize(
    "line",
    [
        f"mysqldump -u root -p{CLAVE} nominas > n.sql",
        f"mysql -h db -uroot -p'{CLAVE}' nominas",
        f"curl -u admin:{CLAVE} https://api.nublo.example/v1",
        f'curl -s --user "admin:{CLAVE}" https://api.nublo.example/v1',
    ],
)
def test_contrasena_en_mysql_y_curl(line):
    assert reglas(line, "copia.sh") == ["cli-password"]
    assert secretos(line, "copia.sh") == [CLAVE]


@pytest.mark.parametrize(
    "line",
    [
        "mysqldump -u root -p nominas > n.sql",
        "mysql -P 3306 --port=3306 -p$CLAVE nominas",
        "mysql -h db nominas; mkdir -pv /tmp/copia2026",
        "curl -u admin https://api.nublo.example:8443/v1",
        'curl -u "$USUARIO:$CLAVE" https://api.nublo.example/v1',
        "curl -u usuario:contraseña https://api.nublo.example/v1",
    ],
)
def test_ordenes_sin_la_contrasena_puesta(line):
    assert reglas(line, "copia.sh") == []


def test_instalacion_desatendida_de_windows():
    line = f"      <Value>{CLAVE}</Value>"
    assert reglas(line, "autounattend.xml") == ["unattend-password"]
    assert reglas(line, "sysprep.xml") == ["unattend-password"]
    assert reglas(line, "otro.xml") == []
    assert reglas("      <Value>*SENSITIVE*DATA*DELETED*</Value>", "unattend.xml") == []


@pytest.mark.parametrize(
    "value",
    [
        "vault:secret/data/db#clave1", "op://Servidores/db1/clave", "ref+awsssm://nominas/db1/clave9",
        "arn:aws:secretsmanager:eu-west-1:123456789012:secret:db1-AbCdEf", "/run/secrets/db1_K7qLm2",
    ],
)  # fmt: skip
def test_decir_donde_esta_guardada_no_es_filtrarla(value):
    assert reglas(f"DB_PASSWORD={value}", ".env") == []
    assert reglas(f'db_password = "{value}"', "a.py") == []


@pytest.mark.parametrize(
    "line",
    [
        "curl " * 40_000,
        "mysql " + "x " * 60_000 + "-pabc",
        'db_password="' + "a1" * 60_000,
        "&pwd=" * 40_000 + "'",
        "Server=a;" * 20_000,
        "new PDO(" * 25_000,
    ],
    ids=["curl", "mysql", "valor", "pwd", "server", "pdo"],
)
def test_una_linea_hecha_para_atascar_no_atasca(line):
    """200 KB en una línea. Sin topes en las expresiones tardaban minutos: bastaba con subir un archivo así."""
    start = time.perf_counter()
    scan_line(line, "x.yml")
    assert time.perf_counter() - start < 20
