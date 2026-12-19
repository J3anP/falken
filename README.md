# Falken

Escáner de reconocimiento rápido escrito en Go, pensado para el día a día de un pentest: barrido de puertos, triage de servicios, recon pasivo y monitoreo de cambios, todo en un solo binario y sin dependencias externas.

## Características

**Escaneo**
- TCP y UDP con worker pool de goroutines: miles de puertos sin que tu CPU sufra.
- Rangos CIDR (`-t 10.0.0.0/24`) y listas de objetivos (`-tL`), con varios hosts escaneados en paralelo.
- Descubrimiento de hosts sin root (no necesita ICMP).
- Rate limit global, por si no quieres que el firewall del objetivo se ponga nervioso.
- Ctrl+C limpio: corta el escaneo y conserva lo encontrado hasta ese momento.

**Triage**
- Banner grabbing de servicios, incluyendo certificados TLS (`-sV`).
- Correlación de versiones con CVEs del NVD, con severidad, puntaje CVSS y marca de explotación activa (CISA KEV). Las firmas se regeneran cada semana y se actualizan con `--update-cves` sin recompilar.
- Triage web: código HTTP, header `Server` y título de la página en cada puerto abierto (`-wt`).
- Detección de WAF/CDN (Cloudflare, Akamai, Imperva...).

**Recon pasivo** (`--passive`)
- Subdominios vía Certificate Transparency (crt.sh).
- Registros DNS (A, MX, NS, TXT, CNAME) y WHOIS.
- Hash del favicon compatible con Shodan.
- Auditoría de headers de seguridad.

**Flujo de trabajo**
- Scope enforcement: lo que no está en tu alcance autorizado no se toca.
- Informe en Markdown listo para el entregable (`--report`).
- Salida JSON, y lista `host:puerto` para encadenar con nuclei, httpx, etc. (`-oG`).
- Diff entre dos escaneos y modo de monitoreo continuo que solo avisa cuando algo cambia.
- Perfil de configuración para no repetir los mismos flags cada vez.

## Instalación

Con Go instalado (1.21+):

```bash
go install github.com/J3anP/falken@latest
```

O clonando el repo y compilando vos mismo:

```bash
git clone https://github.com/J3anP/falken.git
cd falken
go build -o falken .
```

En Windows usa `go build -o falken.exe .`.

## Uso rápido

```bash
./falken -t scanme.nmap.org -p top-100 -sV -wt
```

## Ejemplos por caso de uso

**Recon externo de un dominio**

```bash
./falken -t ejemplo.com -p top-100 -sV -wt --waf --passive --report informe.md -o resultado.json
```

**Barrido de red interna**

```bash
./falken -t 192.168.1.0/24 -p top-100 -sV -wt -hw 10 --report red-interna.md
```

Solo se muestran los hosts que responden; el resto queda resumido al final y en el informe.

**Varios objetivos respetando el alcance del engagement**

```bash
./falken -tL objetivos.txt --scope-file scope.txt -p top-100 -sV -o resultados.json
```

**Encadenar con otras herramientas**

```bash
./falken -t ejemplo.com -p top-100 -oG hosts.txt
cut -f1 hosts.txt | httpx -silent
cut -f1 hosts.txt | nuclei -silent
```

**Comparar dos escaneos (retest)**

```bash
./falken -t 10.0.0.5 -p 1-65535 -sV -o antes.json
# ...días después...
./falken -t 10.0.0.5 -p 1-65535 -sV -o despues.json
./falken --diff-old antes.json --diff-new despues.json
```

**Monitoreo continuo**

```bash
./falken -tL objetivos.txt --scope-file scope.txt -p top-100 -sV --watch 6h
```

Re-escanea cada 6 horas, guarda un snapshot por objetivo y ciclo en `falken-snapshots/` y solo imprime lo que cambió: puertos nuevos, cerrados o con otra versión. Se detiene con Ctrl+C. El intervalo mínimo es 1 minuto.

## Opciones

```
Objetivos
  -t, -target string      IP, dominio o rango CIDR (ej. 10.0.0.0/24)
  -tL string              Archivo con objetivos, uno por línea (acepta CIDR)
  -scope-file string      Alcance autorizado; lo que quede fuera se omite
  -hw int                 Hosts escaneados en paralelo (default 5)

Escaneo
  -p, -ports string       "80,443" / "1-1024" / "top-100" (default "1-1024")
  -w, -workers int        Conexiones concurrentes por host (default 100)
  -rate int               Límite global de conexiones por segundo (0 = sin límite)
  -timeout int            Timeout de conexión en ms (default 800)
  -Pn                     Saltar el descubrimiento de host
  -sU                     Modo UDP en vez de TCP

Triage
  -sV                     Banner de servicio (incluye TLS) + correlación de CVEs
  -wt                     Triage web: status, header Server y título
  -waf                    Detectar WAF/CDN
  -passive                Recon pasivo: subdominios, DNS, WHOIS, favicon, headers

Salida
  -o, -output string      Resultado en JSON
  -oG string              Lista host:puerto para encadenar con otras herramientas
  -report string          Informe en Markdown

Comparación y monitoreo
  -diff-old / -diff-new   Comparar dos reportes JSON sin escanear
  -watch duration         Re-escanear cada intervalo (ej. 30m, 6h) y avisar cambios
  -watch-dir string       Carpeta de snapshots (default "falken-snapshots")

Firmas de CVE
  -update-cves            Descargar las firmas más recientes y salir
  -cve-file string        Archivo con firmas propias, sumadas a las oficiales
  -cve-source string      URL alternativa para --update-cves

Configuración
  -config string          Perfil con opciones por defecto (default ~/.falken.conf)
```

Ojo con `-hw` y `-w`: el máximo de conexiones abiertas a la vez es más o menos `hw × workers`. Si ves errores de "too many open files", baja alguno de los dos o sube el límite con `ulimit -n`.

## Archivo de scope

Una entrada por línea. Las líneas vacías y las que empiezan con `#` se ignoran.

```
# Alcance autorizado — cliente ACME
10.10.0.0/24
192.168.5.20
app.acme.com
*.dev.acme.com
```

- `*.dev.acme.com` cubre los subdominios, pero no `dev.acme.com` en sí.
- Si un dominio no coincide por nombre, Falken lo resuelve y valida su IP contra los rangos.

## Perfil de configuración

Para no escribir siempre los mismos flags, crea `~/.falken.conf` (se carga solo) o pásalo con `--config`:

```ini
# Perfil por defecto
workers = 200
timeout = 600
rate = 300
sV = true
wt = true
scope-file = /home/kali/engagements/acme/scope.txt
```

- Las claves son los nombres de los flags, sin guion.
- Lo que pases por línea de comandos siempre le gana al archivo.

## Correlación de CVEs

Con `-sV`, Falken lee la versión de cada banner y la compara contra una base de firmas: producto + rango de versiones afectadas + CVEs. Las versiones se comparan como números, así que `ProFTPD 1.3.5a` (parcheada) no salta con la firma de `1.3.5`, y `OpenSSL/1.0.1g` no salta con Heartbleed.

La base se genera desde el [NVD](https://nvd.nist.gov/) para los productos que suelen anunciar su versión en el banner: OpenSSH, Dropbear, Apache, Tomcat, nginx, IIS, lighttpd, PHP, OpenSSL, Exim, ProFTPD, vsftpd y Samba. Por defecto incluye las de severidad alta y crítica. Cada coincidencia trae severidad y puntaje CVSS, y las que están en el catálogo [KEV de CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (explotadas activamente) salen primero y marcadas. En la terminal se muestran las 3 más importantes por puerto; el informe y el JSON traen todas.

**Mantener las firmas al día**

```bash
./falken --update-cves
```

Descarga la última versión de [`scanner/signatures.json`](scanner/signatures.json) desde este repo y la guarda en tu carpeta de configuración (`~/.config/falken/` en Linux, `%AppData%\falken\` en Windows). No hace falta recompilar. El binario trae su propia copia, así que sin internet también funciona. Si tus firmas tienen más de 90 días, el escaneo te lo recuerda.

**Agregar firmas propias**

```bash
./falken -t 10.0.0.5 -p top-100 -sV --cve-file mis-firmas.json
```

Mismo formato que `signatures.json`. Se suman a las oficiales:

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

- `product` es el nombre tal como aparece en el banner (`apache`, `openssh`, `microsoft-iis`...), sin distinguir mayúsculas.
- `from` y `to` son inclusivos y aceptan sufijos como `1.0.1f` o `9.7p1`. Para un límite excluyente usa `"to_excl": true` o `"from_excl": true`; sin `from`, el rango no tiene mínimo.
- `severity`, `score` y `kev` son opcionales.

**Regenerar la base desde el NVD** (para mantenedores)

```bash
go run ./cmd/gensigs
```

- Consulta la API del NVD, mezcla el resultado con `scanner/signatures_manual.json` y escribe `scanner/signatures.json`. Ese archivo no se edita a mano.
- Sin clave tarda un par de minutos (el NVD permite 5 consultas cada 30 segundos). Con una [clave gratuita](https://nvd.nist.gov/developers/request-an-api-key) es mucho más rápido: `NVD_API_KEY=tu-clave go run ./cmd/gensigs`.
- `-min-severity MEDIUM` incluye también las de severidad media; `-products openssh,apache` limita los productos.
- Si no hay firmas nuevas, no reescribe el archivo.
- El workflow `.github/workflows/update-signatures.yml` lo corre solo cada lunes y sube los cambios.

**Firmas curadas a mano:** van en `scanner/signatures_manual.json`, para casos que el NVD no cubre bien o para dejar una nota en español. Tienen prioridad sobre las del NVD para el mismo CVE, y el generador les agrega severidad, puntaje y KEV automáticamente. ¿Encontraste una versión vulnerable que falta? Agrégala ahí y manda un pull request.

**Lo que el NVD no cubre:** los CVEs recientes que el NVD todavía no analizó no traen rangos de versiones, así que no entran hasta que los procesa. Para lo urgente, agrégalos a mano.

**Límites, sin vueltas:** esto sirve para priorizar, no para confirmar. Muchas distribuciones parchean sin cambiar el número de versión (un `OpenSSH_8.9p1 Ubuntu` puede estar parcheado), así que cada coincidencia hay que validarla a mano antes de reportarla. Y que no haya coincidencia no significa que el servicio sea seguro. Para escaneo de vulnerabilidades en serio usa nuclei, Nessus u OpenVAS.

## Tests

```bash
go test ./...
```

## Aviso

Esta herramienta es solo para uso en sistemas donde tengas autorización explícita.
El uso no autorizado contra redes de terceros es ilegal. El autor no se hace
responsable del mal uso de esta herramienta.

## Licencia

MIT. Usalo, modificalo, lo que quieras - solo no me culpes si algo explota.