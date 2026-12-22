"""Repaso del 23 de diciembre: secretos de PHP, Windows y Cisco, cuadernos y servicios nuevos."""

import random
import string

import pytest

from leakhound.scanner import scan_text

rng = random.Random(23)
ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
PW = "k9Jd8" + "mQz2x"


def r(n: int, alphabet: str = ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def found(text: str, path: str = "app.php"):
    return [(f.rule.id, f.secret) for f in scan_text(text, path)]


@pytest.mark.parametrize(
    "text, rule",
    [
        (f"define('DB_PASSWORD', '{PW}');", "php-define"),
        (f'define( "SMTP_PASS", "{PW}" );', "php-define"),
        (f"$c = mysqli_connect('localhost', 'root', '{PW}', 'tienda');", "db-connect-password"),
        (f'$c = new mysqli($host, $user, "{PW}", $db);', "db-connect-password"),
        (f"$p = new PDO($dsn, 'root', '{PW}');", "db-connect-password"),
        (f"$p = new PDO('mysql:host=localhost;dbname=t', 'root', '{PW}');", "db-connect-password"),
        (f'$s = ConvertTo-SecureString "{PW}" -AsPlainText -Force', "powershell-securestring"),
        (f"ConvertTo-SecureString -String '{PW}' -AsPlainText -Force", "powershell-securestring"),
        (f"net user ana {PW} /add /domain", "windows-net-user"),
        (f"username admin privilege 15 password 0 {PW}", "cisco-password"),
        (f"enable secret {PW}", "cisco-password"),
    ],
)
def test_passwords_in_everyday_files(text, rule):
    assert found(text) == [(rule, PW)]


def test_wordpress_salt_has_spaces_and_symbols():
    salt = "x}8 k9<3Jd8" + "#mQz|Lp0 vR&7Tn"
    assert found(f"define( 'AUTH_KEY',         '{salt}' );") == [("php-define", salt)]


def test_jupyter_notebook_escapes_the_quotes():
    text = '    "db_password = \\"' + PW + '7Lp4\\"\\n",'
    assert found(text, "notas.ipynb") == [("generic-secret", PW + "7Lp4")]


@pytest.mark.parametrize(
    "text",
    [
        "define('AUTH_KEY', 'put your unique phrase here');",
        "define('DB_PASSWORD', getenv('DB_PASSWORD'));",
        "define('DB_PASSWORD', '');",
        "define('PASSWORD_RESET_URL', $url);",
        "mysqli_connect('localhost', 'root', '', 'tienda');",
        "mysqli_connect($host, $user, $pass, $db);",
        "new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => 'x']);",
        "ConvertTo-SecureString $env:CLAVE -AsPlainText -Force",
        "ConvertTo-SecureString (Read-Host 'Contraseña') -AsPlainText -Force",
        "net user ana * /add",
        "net user ana /delete",
        "net user ana %CLAVE% /add",
        "enable secret 5 $1$abcd$" + "x" * 22,  # tipo 5: es un hash, no la contraseña
        "enable password level",
    ],
)
def test_not_a_secret(text):
    assert found(text) == []


@pytest.mark.parametrize(
    "token, rule",
    [
        ("gh" + "s_" + r(120), "github-token"),
        ("sk-" + "or-v1-" + r(64, HEX), "openrouter-api-key"),
        ("pp" + "lx-" + r(48), "perplexity-api-key"),
        ("sb" + "p_" + r(40, HEX), "supabase-token"),
        ("nf" + "p_" + r(36), "netlify-token"),
        ("ATA" + "TT3" + r(180), "atlassian-token"),
        ("pa" + "t" + r(14) + "." + r(64, HEX), "airtable-token"),
        ("xkey" + "sib-" + r(64, HEX) + "-" + r(16), "brevo-api-key"),
        (r(32, HEX) + "-" + "us14", "mailchimp-api-key"),
        ("ruby" + "gems_" + r(48, HEX), "rubygems-token"),
        ("pscale" + "_tkn_" + r(43), "planetscale-token"),
        (r(14) + ".atlas" + "v1." + r(67), "terraform-cloud-token"),
        ("M" + r(23) + "." + r(6) + "." + r(38), "discord-bot-token"),
    ],
)
def test_more_services(token, rule):
    assert (rule, token) in found(f"valor {token} fin")
