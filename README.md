# leakhound

[![CI](https://github.com/espi0207/leakhound/actions/workflows/ci.yml/badge.svg)](https://github.com/espi0207/leakhound/actions/workflows/ci.yml)
[![Instaladores](https://github.com/espi0207/leakhound/actions/workflows/release.yml/badge.svg)](https://github.com/espi0207/leakhound/actions/workflows/release.yml)

Busca contraseñas, claves de API, tokens y claves privadas que se han colado en el
código, y sobre todo en el **historial de git**. Tiene ventana para usarlo a mano, y en
la terminal funciona también como hook pre-commit para que no se cuele nada, o en
GitHub Actions para que los hallazgos salgan en la pestaña Security del repositorio.

Es Python sin dependencias.

![La ventana de leakhound con el repositorio de ejemplo](docs/ventana.png)

## Descargar

| Sistema | |
|---|---|
| **Windows** 10 y 11 | [Instalador (leakhound-windows.exe)](https://github.com/espi0207/leakhound/releases/latest/download/leakhound-windows.exe) |
| **macOS** 11 o posterior, con chip de Apple | [leakhound-mac.dmg](https://github.com/espi0207/leakhound/releases/latest/download/leakhound-mac.dmg) |
| **Linux** (Ubuntu, Debian, Mint...) | [leakhound-linux.deb](https://github.com/espi0207/leakhound/releases/latest/download/leakhound-linux.deb) |

No están firmados, porque firmar cuesta dinero cada año. Por eso la primera vez el
sistema avisa:

- **Windows** dice "Windows protegió su PC". Pulsa *Más información* y luego *Ejecutar
  de todas formas*. El instalador puede añadir **Buscar secretos con leakhound** al
  menú del clic derecho de las carpetas (en Windows 11, dentro de *Mostrar más
  opciones*). Para buscar en el historial hace falta tener
  [git](https://git-scm.com/download/win).
- **macOS**: arrastra leakhound a Aplicaciones y ábrelo. Dirá que no puede comprobar si
  es seguro; ve a *Ajustes del Sistema > Privacidad y seguridad*, baja hasta el aviso
  de leakhound y pulsa *Abrir igualmente*. Solo hace falta una vez.
- **Linux**: `sudo apt install ./leakhound-linux.deb`. Instala también la versión de
  terminal (`leakhound`).

Para verlo funcionar: *Archivo > Probar con un repositorio de ejemplo* crea un
repositorio en el que alguien sube unas claves y las "borra" en el commit siguiente.

Los tres se construyen y se prueban en GitHub Actions: la CI instala cada uno, lo abre
con el ejemplo y comprueba que encuentra lo que tiene que encontrar.

## Por qué el historial

El error típico: alguien sube un archivo con la contraseña de la base de datos, se da
cuenta, la cambia por una variable de entorno y hace commit. El código queda limpio,
pero la contraseña sigue en el commit anterior, y cualquiera que clone el repo la ve
con `git log -p`. En un repo público hay bots que buscan exactamente eso a los pocos
minutos de un push.

`leakhound history` lee todo el historial, de todas las ramas, y dice en qué commit
entró cada secreto y si sigue en el código o ya "se borró".

## Instalación (para la terminal)

Python 3.10 o superior y git.

```bash
git clone https://github.com/espi0207/leakhound.git
cd leakhound
python -m venv .venv
source .venv/bin/activate        # en Windows: .venv\Scripts\activate
pip install -e .
```

## Probarlo

```bash
leakhound demo
```

Crea un repositorio temporal en el que alguien sube credenciales, las "borra" en otro
commit y más tarde sube un script con un token. Luego escanea el código actual y el
historial. Lo del historial:

```text
[CRÍTICA] Token de GitHub  deploy.sh:3
          ghp_… (40 caracteres)  huella 81202ba3aeb729b6
          añadido en 50377b15 por Ana el 2026-09-26; sigue en el código

[CRÍTICA] Clave secreta de AWS  settings.py:3
          frL1… (40 caracteres)  huella 46b9521b318d38b3
          añadido en 72854ab8 por Ana el 2026-09-26; ya no está en el código, pero sí en el historial

[ALTA]    Contraseña dentro de una URL  settings.py:1
          u8jz… (16 caracteres)  huella 5cb1c4cf6901a712
          añadido en 72854ab8 por Ana el 2026-09-26; ya no está en el código, pero sí en el historial
...
```

Los secretos nunca se imprimen enteros, ni en el texto ni en el JSON ni en el SARIF.
Un informe de seguridad no debería filtrar lo mismo que busca.

## Uso

```bash
leakhound scan                      # el directorio actual
leakhound scan src/ config/.env     # archivos o carpetas concretas
leakhound history                   # todo el historial del repo en el que estás
leakhound rules                     # lista de reglas
```

`--format json` o `--format sarif` cambian la salida, y `-o archivo` la guarda. Sale
con código 1 si encuentra algo, 0 si no y 2 si hay un error (también si algún archivo
o carpeta no se ha podido leer: un análisis a medias no da el código por bueno).

### Solo lo nuevo, con `--baseline`

En un proyecto que ya tiene secretos antiguos (que hay que ir rotando), se guarda la
foto de hoy y a partir de ahí solo se avisa de los que aparezcan nuevos:

```bash
leakhound history . --format json -o leakhound-base.json   # la foto de hoy
leakhound history . --baseline leakhound-base.json         # solo lo que no estaba
```

### Como hook pre-commit

```bash
leakhound hook install
```

Desde ese momento, cada `git commit` revisa lo que vas a subir y lo cancela si hay un
secreto. Si es un falso positivo, lo explica al cancelar: se puede ignorar esa línea o
saltarse la comprobación una vez con `git commit --no-verify`. `leakhound hook
uninstall` lo quita (y nunca toca un hook que no haya puesto él).

### En GitHub Actions

Con este workflow los hallazgos aparecen en la pestaña **Security > Code scanning**
del repositorio, marcados en la línea exacta:

```yaml
name: Secretos
on: [push, pull_request]

jobs:
  leakhound:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # para poder subir el SARIF
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0       # sin esto solo se descarga el último commit
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/espi0207/leakhound
      - run: leakhound history . --format sarif -o leakhound.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: leakhound.sarif
```

### Ignorar falsos positivos

- En la propia línea: un comentario con `leakhound:ignore`.
- En un archivo `.leakhound-ignore` en la raíz del repo, con la huella que sale en cada
  hallazgo o con rutas:

```text
# token de ejemplo de la documentación, ya revocado
81202ba3aeb729b6
tests/fixtures/*
```

  Las rutas funcionan como en `.gitignore`: vale un comodín (`tests/fixtures/*`), una
  carpeta (`tests/fixtures` o `tests/`) y un nombre suelto, que cuenta esté donde esté
  (`config.example.py`).

## Qué busca

Formatos concretos, que casi nunca fallan: claves privadas (RSA, EC, OpenSSH, PGP,
PuTTY y age), claves de AWS y de almacenamiento de Azure, secretos de aplicaciones de
Azure, tokens de GitHub, GitLab (también los de runner y despliegue), Slack, npm, PyPI,
Hugging Face, DigitalOcean, Docker Hub, Shopify, Databricks, Grafana, New Relic y
Postman, webhooks de Slack y Discord, tokens de bots de Telegram, claves de Stripe (y sus
secretos de webhook), Google (también el secreto de OAuth), SendGrid, Mailgun, Twilio,
OpenAI, Anthropic, Groq, xAI y Replicate, Tailscale, HashiCorp Vault, Doppler, Heroku,
Pulumi, Sentry, Linear, Notion y Figma, OpenRouter, Perplexity, Supabase, Netlify,
Atlassian, Airtable, Brevo, Mailchimp, RubyGems, PlanetScale, Terraform Cloud y los bots
de Discord, claves privadas de WireGuard, y JWT.

Contraseñas escritas donde suelen acabar en una web o en una red pequeña: el `define()` de
PHP (el `wp-config.php` de WordPress, con sus claves de sesión), `mysqli_connect(...)` y
`new PDO(...)`, `ConvertTo-SecureString "..." -AsPlainText` y `net user` en scripts de
Windows, y configuraciones de Cisco (en claro y las de tipo 7, que se descifran al momento).

Además, hashes de contraseñas (bcrypt y los de `/etc/shadow`), que no sirven para entrar tal cual pero se pueden intentar romper sin conexión,
contraseñas en un `.netrc`, tokens escritos en una cabecera `Authorization: Bearer ...`
(en el código o en un `curl` de un script) y contraseñas en una línea de órdenes
(`mysqldump --password=...`, `sshpass -p ...`).

También mira `.git/config`, aunque no entra en el resto de `.git`: ahí se queda el token
cuando se clona con `https://usuario:token@github.com/...`, y viaja con la carpeta si se
copia o se sube a un servidor. Y lee los archivos en UTF-16, que es como escribe
PowerShell 5 con `>`.

También las contraseñas que inventa una persona (`Verano-2026`), que no parecen aleatorias: se buscan donde el nombre
solo puede ser una contraseña (`MYSQL_ROOT_PASSWORD`, `admin_password`, `EMAIL_HOST_PASSWORD`...), en `.pgpass`, en
`mysqldump -p...`, en `curl -u` y en las instalaciones desatendidas de Windows (`unattend.xml`).

Y unas reglas genéricas: contraseñas dentro de URLs (`postgres://app:xxx@db/...` o
`?password=...`), en cadenas de conexión de .NET y ODBC (`Server=...;Password=...`),
en etiquetas XML (`<dbPassword>...</dbPassword>`) y asignaciones del tipo
`DB_PASSWORD = "..."`. Estas son las difíciles, porque una
regla así salta con cualquier cosa. Para que no lo haga:

- El valor tiene que parecer aleatorio (entropía de Shannon alta). `"contraseña123"` no
  lo parece; un token, sí.
- Se descartan los valores de ejemplo (`changeme`, `your-token`, `XXXX`), las
  plantillas (`{password}`, `${DB_PASS}`, `{{ secrets.X }}`) y los nombres de variable
  (`"?InterpolationInTemplate"`).
- Si el valor está en base64, se descodifica: `Zm9vYmFyOmZvb2Jhcg==` es
  `foobar:foobar` y no merece un aviso. `YWRtaW46...` con una contraseña de verdad
  dentro, sí.
- Los valores sin comillas solo cuentan en archivos de configuración (`.env`, `.yml`,
  `.ini`, `.npmrc`, `.pypirc`, `.tfvars`...). En código, `token = request.headers` es una variable, no un secreto.

Cada uno de esos filtros salió de probarlo contra código real. Sobre unos 10.000
archivos de dependencias de npm y de la biblioteca estándar de Python, la primera
versión daba 22 avisos. La actual da uno, y tiene toda la pinta de ser de verdad: un
token de Coveralls que se quedó dentro de un paquete de npm muy usado. Las reglas de
noviembre de 2026 las pasé por los 6.363 archivos de `/usr/lib/python3/dist-packages` y
la documentación de `/usr/share/doc`: solo saltan los hashes de ejemplo de la
documentación de passlib (son hashes de verdad, por eso tienen prioridad baja) y una
contraseña de mentira en un formulario de ejemplo.

En el historial también se leen los merges: lo que se escribe al resolver un conflicto
no está en ningún otro commit. Y cada clave privada tiene su propia huella (la cabecera
más la primera línea del cuerpo), así que ignorar una no ignora todas las del mismo tipo.

## Si encuentras un secreto

Hay que darlo por filtrado. Lo primero es revocarlo en el servicio y generar uno nuevo;
reescribir el historial (con `git filter-repo`) viene después, y si el repo ya era
público no arregla nada: puede haber copias en cualquier parte.

## Limitaciones

- No comprueba si un secreto sigue activo: eso exigiría usarlo contra el servicio, y un
  escáner no debería hacer peticiones con credenciales que no son suyas.
- Las reglas genéricas se pueden equivocar hacia los dos lados. Una contraseña corta o
  hecha de palabras normales no se detecta.
- Solo lee archivos de texto de menos de 2 MB (de los más grandes avisa, para que se sepa
  que se han quedado sin mirar) y no entra en `node_modules`, `.venv` y similares.

## Pruebas

```bash
pip install -e ".[dev]"
pytest
```

Los secretos de las pruebas y de la demo se generan al ejecutarse, montados por
partes: en el código fuente no hay ninguno completo. Si lo hubiera, el propio GitHub
podría bloquear el push, y la CI de este repo, que pasa leakhound por su propio
historial, fallaría.

La ventana (`leakhound/gui.py`) usa Tkinter, que viene con Python, y hace el trabajo
lento en otro hilo para no quedarse congelada. Los instaladores los construye
[`release.yml`](.github/workflows/release.yml) en una máquina de cada sistema:
PyInstaller e Inno Setup para Windows, PyInstaller para la app de macOS y un `.deb` que
usa el Python del sistema para Linux. Con cada cambio se construyen y se prueban. Para
publicarlos en Releases basta con *Actions > Instaladores > Run workflow* marcando
*Publicar* (o subir una etiqueta: `git tag v1.1.0 && git push --tags`).

## Licencia

[MIT](LICENSE)
