package scanner

import "strings"

// cveSignature es una entrada interna de la tabla curada: un patrón de
// texto a buscar en un banner (en minúsculas) y los CVEs públicos
// asociados a esa versión específica.
type cveSignature struct {
	pattern string
	cveIDs  []string
	note    string
}

// CVEMatch es la forma que se expone hacia afuera (JSON, terminal).
type CVEMatch struct {
	CVEIDs []string `json:"cve_ids"`
	Note   string   `json:"note"`
}

// knownVulnerableBanners es una tabla curada de patrones de banner
// históricamente asociados a CVEs públicos y bien documentados — el
// mismo enfoque que usan vulners.nse de Nmap o vulscan: correlación de
// cadena de versión contra una lista conocida, sin verificar ni
// explotar nada. No es una base completa de CVEs (eso requeriría
// consultar NVD en vivo); son los casos de referencia más conocidos.
var knownVulnerableBanners = []cveSignature{
	{"vsftpd 2.3.4", []string{"CVE-2011-2523"}, "Backdoor conocido en este build específico de vsftpd"},
	{"proftpd 1.3.3", []string{"CVE-2010-4221"}, "Buffer overflow conocido en ProFTPD 1.3.3"},
	{"apache/2.4.49", []string{"CVE-2021-41773"}, "Path traversal / RCE conocido en Apache 2.4.49"},
	{"apache/2.4.50", []string{"CVE-2021-42013"}, "Variante del path traversal de Apache 2.4.49"},
	{"microsoft-iis/6.0", []string{"CVE-2017-7269"}, "Buffer overflow conocido en IIS 6.0 (WebDAV)"},
	{"samba 3.0.20", []string{"CVE-2007-2447"}, "RCE conocido vía username map script"},
	{"openssl/1.0.1", []string{"CVE-2014-0160"}, "Verificar patch level exacto: posible Heartbleed en 1.0.1 a-f"},
	{"nginx/1.3.9", []string{"CVE-2013-2028"}, "Stack buffer overflow conocido en este rango de versiones"},
	{"nginx/1.4.0", []string{"CVE-2013-2028"}, "Stack buffer overflow conocido en este rango de versiones"},
	{"wordpress 4.7", []string{"CVE-2017-1001000"}, "Privilege escalation conocido vía REST API"},
	{"drupal 7.", []string{"CVE-2014-3704"}, "SQLi conocido ('Drupalgeddon') en Drupal 7.x sin parchear"},
	{"openssh_7.2", []string{"CVE-2016-6210"}, "User enumeration conocido por timing en OpenSSH 7.2"},
}

// CorrelateCVEs busca, dentro de un banner de servicio ya detectado por
// -sV, coincidencias con la tabla de versiones históricamente
// vulnerables. Devuelve los CVEs asociados si hay match, o nil si no hay
// ninguno conocido — ausencia de match NO significa ausencia de
// vulnerabilidades, solo que esa versión no está en esta tabla curada.
func CorrelateCVEs(banner string) []CVEMatch {
	if banner == "" {
		return nil
	}
	lower := strings.ToLower(banner)

	var hits []CVEMatch
	for _, sig := range knownVulnerableBanners {
		if strings.Contains(lower, sig.pattern) {
			hits = append(hits, CVEMatch{CVEIDs: sig.cveIDs, Note: sig.note})
		}
	}
	return hits
}