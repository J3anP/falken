<h1 align="center">Falken</h1>

<p align="center">
  Reconocimiento de red y triage de servicios para pentesting, en un solo binario.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.21+-00ADD8?logo=go&logoColor=white" alt="Go 1.21+">
  <img src="https://img.shields.io/badge/dependencias-0-brightgreen" alt="Sin dependencias">
  <img src="https://img.shields.io/badge/plataformas-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey" alt="Linux, Windows y macOS">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-MIT-blue" alt="Licencia MIT"></a>
  <a href="https://github.com/J3anP/falken/releases/latest"><img src="https://img.shields.io/github/v/release/J3anP/falken?label=versi%C3%B3n" alt="Última versión"></a>
  <a href="https://github.com/J3anP/falken/actions/workflows/tests.yml"><img src="https://github.com/J3anP/falken/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <a href="https://github.com/J3anP/falken/actions/workflows/update-signatures.yml"><img src="https://github.com/J3anP/falken/actions/workflows/update-signatures.yml/badge.svg" alt="Firmas de CVE"></a>
</p>

---

Falken cubre la primera fase de un pentest: encontrar qué hosts responden, qué puertos tienen abiertos, qué servicio y versión corre en cada uno y cuáles de esas versiones tienen vulnerabilidades públicas. Al terminar entrega un informe listo para el cliente.

Está escrito en Go usando solo la librería estándar. El resultado es un ejecutable sin dependencias que no necesita root ni Npcap, lo que lo hace práctico en máquinas donde no se puede instalar nada.

<p align="center">
  <img src="docs/apache-2.4.49.png" alt="Falken detectando CVE-2021-41773 en Apache 2.4.49" width="900">
</p>

## Características

- Escaneo TCP y UDP concurrente, con rate limit global.
- Rangos CIDR y listas de objetivos, con varios hosts escaneados en paralelo.
- Descubrimiento de hosts sin ICMP ni privilegios.
- Banner grabbing, incluido el certificado TLS, y versión desde los headers HTTP.
- Correlación de versiones con CVEs del NVD, con severidad, puntaje CVSS y marca de explotación activa (CISA KEV).
- Nivel de confianza por coincidencia: descarta los CVEs que Debian y Ubuntu ya parchearon sin cambiar la versión.
- Triage web: código HTTP, headers que delatan versiones, generador del CMS y título de cada servicio web.
- Detección de WAF y CDN.
- Recon pasivo: subdominios por Certificate Transparency, DNS, WHOIS, hash de favicon y headers de seguridad.
- Control de alcance: los objetivos fuera del scope autorizado no se tocan.
- Salida en terminal, JSON, Markdown y lista `host:puerto` para encadenar con otras herramientas.
- Comparación entre escaneos y monitoreo continuo con aviso de cambios.

## Instalación

### Binarios

Descarga el archivo de tu sistema desde [Releases](https://github.com/J3anP/falken/releases/latest), descomprímelo y ejecuta `falken` (o `falken.exe` en Windows). No requiere instalar nada más.

```bash
# Linux (x86_64)
curl -LO https://github.com/J3anP/falken/releases/latest/download/falken_linux_amd64.tar.gz
tar -xzf falken_linux_amd64.tar.gz
./falken_linux_amd64/falken -h
```

Cada versión incluye `checksums.txt` para verificar la descarga con `sha256sum -c checksums.txt --ignore-missing`.

### Con Go

Requiere Go 1.21 o superior.

```bash
go install github.com/J3anP/falken@latest
```

Desde el código fuente:

```bash
git clone https://github.com/J3anP/falken.git
cd falken
go build -o falken .        # en Windows: go build -o falken.exe .
```

## Uso rápido

```bash
falken -t 10.10.0.5 -p top-100 -sV
```

Con `-sV`, Falken toma la versión de cada servicio y la cruza con la base de CVEs. En la captura de arriba, un Apache 2.4.49 en un puerto no estándar aparece con CVE-2021-41773 en confianza alta y marcado como explotado activamente según CISA KEV.

### Menos falsos positivos

Las distribuciones Linux parchean sin cambiar el número de versión, así que un escáner que solo mira la versión marca como vulnerable un servidor ya corregido. Falken lee la revisión del paquete en el banner y la compara con los avisos de seguridad de Ubuntu y Debian:

<p align="center">
  <img src="docs/ubuntu-openssh.png" alt="Falken descartando 11 CVEs parcheados por Ubuntu en OpenSSH 8.9p1" width="900">
</p>

En este OpenSSH 8.9p1 de Ubuntu 22.04, 11 de las 12 coincidencias por versión se descartan porque Ubuntu ya publicó el parche. Queda una para validar a mano. El detalle de cada descarte está en el informe (`-report`).

## Casos de uso

### Reconocimiento externo de un dominio

```bash
falken -t ejemplo.com -p top-100 -sV -wt -waf -passive -report informe.md -o resultado.json
```

### Barrido de una red interna

```bash
falken -t 192.168.1.0/24 -p top-100 -sV -wt -hw 10 -report red-interna.md
```

Solo se muestran los hosts que responden. Los demás quedan resumidos al final y en el informe.

### Varios objetivos dentro de un alcance definido

```bash
falken -tL objetivos.txt -scope-file scope.txt -p top-100 -sV -o resultados.json
```

### Encadenar con otras herramientas

```bash
falken -t ejemplo.com -p top-100 -oG hosts.txt
cut -f1 hosts.txt | httpx -silent
cut -f1 hosts.txt | nuclei -silent
```

### Retest: comparar dos escaneos

```bash
falken -t 10.0.0.5 -p 1-65535 -sV -o antes.json
falken -t 10.0.0.5 -p 1-65535 -sV -o despues.json
falken -diff-old antes.json -diff-new despues.json
```

### Monitoreo continuo

```bash
falken -tL objetivos.txt -scope-file scope.txt -p top-100 -sV -watch 6h
```

Re-escanea cada 6 horas, guarda un snapshot JSON por objetivo y ciclo en `falken-snapshots/` e imprime solo los cambios: puertos nuevos, cerrados o con otra versión. El intervalo mínimo es de 1 minuto. Se detiene con Ctrl+C.

## Opciones

Go acepta cada opción con uno o dos guiones (`-report` o `--report`).

**Objetivos**

| Opción | Descripción | Por defecto |
|---|---|---|
| `-t`, `-target` | IP, dominio o rango CIDR (`10.0.0.0/24`) | |
| `-tL` | Archivo con un objetivo por línea; acepta CIDR | |
| `-scope-file` | Alcance autorizado; los objetivos fuera de él se omiten | |
| `-hw` | Hosts escaneados en paralelo | `5` |

**Escaneo**

| Opción | Descripción | Por defecto |
|---|---|---|
| `-p`, `-ports` | Puertos: `80,443`, `1-1024` o `top-100` | `1-1024` |
| `-w`, `-workers` | Conexiones simultáneas por host | `100` |
| `-rate` | Máximo de conexiones por segundo, global (`0` = sin límite) | `0` |
| `-timeout` | Timeout de conexión en milisegundos | `800` |
| `-Pn` | Omitir el descubrimiento y tratar el host como activo | |
| `-sU` | Escaneo UDP con sondas para DNS (53), NTP (123) y SNMP (161) | |

**Análisis**

| Opción | Descripción |
|---|---|
| `-sV` | Banner de cada servicio, certificado TLS, versión en headers HTTP y correlación con CVEs |
| `-wt` | Triage web en todos los puertos: código HTTP, `Server`, `X-Powered-By`, generador del CMS y título |
| `-waf` | Detección de WAF/CDN: Cloudflare, Akamai, AWS CloudFront, Imperva, F5 BIG-IP, Sucuri, Barracuda, FortiWeb, ModSecurity |
| `-passive` | Subdominios (crt.sh), registros DNS, WHOIS, hash de favicon y headers de seguridad |

**Salida**

| Opción | Descripción |
|---|---|
| `-o`, `-output` | Resultados en JSON |
| `-oG` | Lista `host:puerto` con el servicio, separada por tabulador |
| `-report` | Informe en Markdown |

**Comparación y monitoreo**

| Opción | Descripción | Por defecto |
|---|---|---|
| `-diff-old`, `-diff-new` | Comparar dos reportes JSON sin escanear | |
| `-watch` | Re-escanear cada intervalo (`30m`, `6h`) y avisar cambios | |
| `-watch-dir` | Carpeta de snapshots | `falken-snapshots` |

**Firmas de CVE y configuración**

| Opción | Descripción | Por defecto |
|---|---|---|
| `-update-cves` | Descargar la base de firmas más reciente y salir | |
| `-cve-file` | Firmas propias, sumadas a las oficiales | |
| `-cve-source` | URL alternativa para `-update-cves` | este repositorio |
| `-config` | Perfil con opciones por defecto | `~/.falken.conf` |

El máximo de conexiones abiertas a la vez es aproximadamente `hw × workers`. Si aparece el error `too many open files`, reduce uno de los dos valores o sube el límite con `ulimit -n`.

## Archivo de alcance

Un elemento por línea. Las líneas vacías y las que empiezan con `#` se ignoran.

```text
# Alcance autorizado: cliente ACME
10.10.0.0/24
192.168.5.20
app.acme.com
*.dev.acme.com
```

`*.dev.acme.com` cubre los subdominios, pero no `dev.acme.com`. Si un dominio no coincide por nombre, Falken lo resuelve y compara sus IPs con los rangos del archivo.

## Perfil de configuración

Para no repetir las mismas opciones en cada escaneo, crea `~/.falken.conf` o indica otro archivo con `-config`. Las claves son los nombres de las opciones, sin guion. Lo que se pase por línea de comandos tiene prioridad sobre el archivo.

```ini
workers = 200
timeout = 600
rate = 300
sV = true
wt = true
scope-file = /home/kali/engagements/acme/scope.txt
```

## Correlación de CVEs

Con `-sV`, Falken extrae el producto y la versión de cada servicio y los compara con una base de firmas generada desde el [NVD](https://nvd.nist.gov/). La base cubre productos que suelen anunciar su versión: OpenSSH, Dropbear, Apache, Tomcat, nginx, IIS, lighttpd, PHP, OpenSSL, Exim, ProFTPD, vsftpd y Samba.

La versión se busca en varias fuentes, no solo en la primera línea del banner:

| Fuente | Ejemplo |
|---|---|
| Saludo del servicio | `SSH-2.0-OpenSSH_9.6p1`, `220 (vsFTPd 2.3.4)` |
| Header `Server` | `Apache/2.4.49 (Unix)` |
| Headers `X-Powered-By` y `X-AspNet-Version` | `PHP/8.1.2-1ubuntu2.14` |
| `<meta name="generator">` de la página | `WordPress 6.4.2` |

Si un puerto no envía banner, devuelve solo la línea de estado HTTP o un certificado TLS, Falken lo sondea por HTTP(S) aunque no se haya pedido `-wt`. Así detecta servidores web en puertos no estándar.

Cada coincidencia lleva un nivel de confianza:

| Confianza | Cuándo | Ejemplo |
|---|---|---|
| Alta | Compilación oficial, o paquete de Debian/Ubuntu anterior al parche | `Apache/2.4.49 (Unix)`, `OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` |
| Media | Paquete de Debian/Ubuntu sin datos de parche para esa versión | `OpenSSH_9.3p1 Ubuntu-1ubuntu3` |
| Baja | Versión de distribución sin revisión visible: puede estar parcheada | `Apache/2.4.52 (Ubuntu)`, `Apache/2.4.6 (CentOS)` |
| Descartado | La revisión del paquete ya incluye el parche | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` |

Debian y Ubuntu corrigen los CVEs sin cambiar la versión original, pero algunos servicios (OpenSSH, PHP) muestran la revisión del paquete. Falken la compara, con el mismo algoritmo que `dpkg`, contra la revisión que corrige cada CVE según los avisos de seguridad de Ubuntu y el Debian Security Tracker. Los descartados se resumen en una línea en la terminal y se detallan aparte en el informe.

- Las versiones se comparan numéricamente y respetan sufijos: `ProFTPD 1.3.5a` no coincide con una firma de `1.3.5`, y `OpenSSL 1.0.1g` no coincide con Heartbleed.
- Dentro de cada nivel de confianza, las vulnerabilidades del catálogo [KEV de CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), es decir, las explotadas activamente, aparecen primero y marcadas.
- La terminal muestra las tres más relevantes por puerto; el JSON y el informe las incluyen todas.

### Actualizar las firmas

```bash
falken -update-cves
```

Descarga la última versión de [`scanner/signatures.json`](scanner/signatures.json) y la guarda en la carpeta de configuración del usuario (`~/.config/falken/` en Linux, `%AppData%\falken\` en Windows). No requiere recompilar. El binario incluye su propia copia, así que también funciona sin conexión. Si la base tiene más de 90 días, el escaneo lo indica.

### Firmas propias

```bash
falken -t 10.0.0.5 -p top-100 -sV -cve-file mis-firmas.json
```

```json
{
  "signatures": [
    {
      "product": "openssh",
      "affected": [{ "from": "8.5p1", "to": "9.7p1" }],
      "cves": ["CVE-2024-6387"],
      "note": "regreSSHion"
    }
  ]
}
```

| Campo | Descripción |
|---|---|
| `product` | Nombre del producto tal como aparece en el banner (`apache`, `openssh`, `microsoft-iis`) |
| `affected` | Rangos de versiones. `from` y `to` son inclusivos; `from_excl` y `to_excl` los vuelven excluyentes. Sin `from`, el rango no tiene mínimo |
| `cves` | Identificadores CVE |
| `note` | Descripción breve |
| `severity`, `score`, `kev` | Opcionales: severidad, puntaje CVSS y si figura en CISA KEV |
| `fixed` | Opcional: por distribución (`debian`, `ubuntu`), las versiones de paquete que corrigen el CVE, sin epoch (`"8.9p1-3ubuntu0.10"`) |

### Limitaciones

La correlación se basa en la versión que anuncia el servicio, por lo que sirve para priorizar, no para confirmar.

- Los descartes por parche solo funcionan cuando el servicio muestra la revisión del paquete de Debian o Ubuntu. Apache y nginx no la muestran, y Red Hat, CentOS o Rocky tampoco: esas coincidencias quedan en confianza baja.
- Un servicio que oculta su versión (`ServerTokens Prod`, `server_tokens off`) no genera coincidencias.
- La ausencia de coincidencias no implica que el servicio sea seguro.

Cada coincidencia debe validarse antes de reportarse como hallazgo. Para confirmar, usa herramientas como nuclei, Nessus u OpenVAS; la única forma de eliminar por completo el problema de los parches es un escaneo autenticado que lea los paquetes instalados.

## Mantenimiento de la base de firmas

`scanner/signatures.json` se genera automáticamente y no se edita a mano. Lo produce `cmd/gensigs` a partir de la API del NVD y de las firmas curadas en `scanner/signatures_manual.json`, y le agrega las revisiones de paquete que corrigen cada CVE de OpenSSH y PHP según los [avisos de Ubuntu](https://github.com/canonical/ubuntu-security-notices) y el [Debian Security Tracker](https://security-tracker.debian.org/tracker/).

```bash
go run ./cmd/gensigs
```

| Opción | Descripción | Por defecto |
|---|---|---|
| `-min-severity` | Severidad mínima a incluir: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | `HIGH` |
| `-products` | Limitar a ciertos productos (`openssh,apache`) | todos |
| `-api-key` | Clave de la API del NVD; también se lee de `NVD_API_KEY` | |
| `-no-distro` | No descargar los datos de parches de Debian/Ubuntu | |

Si no hay CVEs nuevos, el archivo no se reescribe. Si los avisos de Debian o Ubuntu no responden, el generador avisa y continúa: esas coincidencias quedan en confianza media hasta la siguiente ejecución. Las firmas manuales tienen prioridad sobre las del NVD para el mismo CVE, y el generador les agrega severidad, puntaje y marca KEV. Los CVEs que el NVD todavía no analizó no traen rangos de versiones y no se incluyen hasta que lo hace; los casos urgentes se pueden agregar a mano.

### Clave de la API del NVD

No es obligatoria: sin clave se generan exactamente las mismas firmas. Solo cambia la velocidad y la estabilidad.

| | Sin clave | Con clave |
|---|---|---|
| Límite del NVD | 5 consultas cada 30 s | 50 consultas cada 30 s |
| Duración aproximada | 2 minutos | 20 segundos |
| Rechazos del NVD | Más frecuentes, sobre todo desde GitHub Actions | Poco frecuentes |

Ante un rechazo, el generador reintenta hasta cinco veces; si aun así falla, el archivo anterior se conserva. La clave se solicita gratis en [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key).

```bash
NVD_API_KEY=tu-clave go run ./cmd/gensigs            # Linux / macOS
$env:NVD_API_KEY="tu-clave"; go run ./cmd/gensigs    # Windows PowerShell
```

### Actualización automática

El workflow [`update-signatures.yml`](.github/workflows/update-signatures.yml) regenera la base cada lunes y publica los cambios en el repositorio. Para que sea estable, guarda la clave como secret `NVD_API_KEY` en *Settings → Secrets and variables → Actions*. Para ejecutarlo manualmente, usa *Actions → Actualizar firmas de CVE → Run workflow*.

## Desarrollo

```text
falken/
├── main.go                  Línea de comandos y orquestación
├── cmd/gensigs/             Generador de la base de firmas (NVD, Debian, Ubuntu)
├── scanner/
│   ├── scan.go, udp.go      Escaneo TCP y UDP
│   ├── discovery.go         Descubrimiento de hosts
│   ├── banner.go, tls.go    Banners y certificados
│   ├── webtriage.go, waf.go Triage web y detección de WAF
│   ├── cve.go               Correlación de CVEs
│   ├── confidence.go        Confianza y parches de Debian/Ubuntu
│   ├── signatures*.json     Base de firmas
│   ├── passive.go, ...      Reconocimiento pasivo
│   ├── scope.go, targets.go Alcance y objetivos
│   └── report.go, ...       Formatos de salida
├── docs/                    Capturas del README
└── .github/workflows/       Tests, publicación de versiones y firmas semanales
```

```bash
go test ./...
```

Para publicar una versión, crea una etiqueta y súbela; el workflow `release.yml` compila los binarios y los publica en Releases:

```bash
git tag v1.0.1
git push origin v1.0.1
```

## Uso responsable

Falken está pensado para pruebas de seguridad autorizadas. Úsalo solo contra sistemas propios o para los que tengas permiso explícito y por escrito. El acceso no autorizado a sistemas de terceros es un delito en la mayoría de los países. El autor no se responsabiliza por el mal uso de esta herramienta.

## Licencia

Distribuido bajo la [licencia MIT](LICENSE). Desarrollado por **l4nc3l0t**.