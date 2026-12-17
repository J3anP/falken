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
- Correlación de versiones con CVEs públicos conocidos (vsftpd 2.3.4, Apache 2.4.49, Heartbleed, etc.).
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

## Sobre la correlación de CVEs

Compara la versión del banner contra una tabla curada de versiones con CVEs públicos muy conocidos. Sirve para priorizar, no para confirmar: una coincidencia hay que validarla a mano antes de reportarla, y que no haya coincidencia no significa que el servicio esté libre de vulnerabilidades. Para un escaneo de vulnerabilidades en serio usa nuclei, Nessus u OpenVAS.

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