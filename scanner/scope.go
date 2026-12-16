package scanner

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

// ScopeEntry es una unidad del alcance autorizado: un bloque CIDR, o un
// patrón de dominio (exacto o con comodín "*.").
type ScopeEntry struct {
	CIDR     *net.IPNet
	Domain   string // "" si la entrada es un CIDR
	Wildcard bool
}

// Scope junta todas las entradas autorizadas cargadas desde el archivo
// de scope. Nada fuera de esta lista debería tocarse en un engagement
// con alcance definido.
type Scope struct {
	Entries []ScopeEntry
}

// LoadScope lee un archivo de scope: una entrada por línea. Líneas vacías
// y las que empiezan con # se ignoran. Acepta IPs sueltas (tratadas como
// /32 o /128), rangos CIDR (10.0.0.0/24) y dominios (ejemplo.com,
// *.ejemplo.com).
func LoadScope(path string) (*Scope, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("no se pudo abrir el archivo de scope: %w", err)
	}
	defer f.Close()

	scope := &Scope{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.Contains(line, "/") {
			_, ipnet, err := net.ParseCIDR(line)
			if err != nil {
				return nil, fmt.Errorf("entrada de scope inválida (CIDR): %q", line)
			}
			scope.Entries = append(scope.Entries, ScopeEntry{CIDR: ipnet})
			continue
		}

		if ip := net.ParseIP(line); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			_, ipnet, _ := net.ParseCIDR(fmt.Sprintf("%s/%d", line, bits))
			scope.Entries = append(scope.Entries, ScopeEntry{CIDR: ipnet})
			continue
		}

		wildcard := strings.HasPrefix(line, "*.")
		domain := strings.ToLower(strings.TrimPrefix(line, "*."))
		scope.Entries = append(scope.Entries, ScopeEntry{Domain: domain, Wildcard: wildcard})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(scope.Entries) == 0 {
		return nil, fmt.Errorf("el archivo de scope no tiene entradas válidas")
	}
	return scope, nil
}

// Allows determina si target (tal como se escribió en -t o en una línea
// de -tL) está cubierto por el scope. Si target es un dominio, además
// intenta resolverlo y valida la IP resultante contra los CIDR del
// scope — muchos scopes corporativos se definen por rango de red, no
// solo por nombre.
func (s *Scope) Allows(target string) bool {
	if ip := net.ParseIP(target); ip != nil {
		for _, e := range s.Entries {
			if e.CIDR != nil && e.CIDR.Contains(ip) {
				return true
			}
		}
		return false
	}

	targetLower := strings.ToLower(target)
	for _, e := range s.Entries {
		if e.Domain == "" {
			continue
		}
		if !e.Wildcard && e.Domain == targetLower {
			return true
		}
		if e.Wildcard && strings.HasSuffix(targetLower, "."+e.Domain) {
			return true
		}
	}

	// Best-effort: resolver el dominio y comparar su IP contra los CIDR.
	if ips, err := net.LookupHost(target); err == nil {
		for _, ipStr := range ips {
			ip := net.ParseIP(ipStr)
			if ip == nil {
				continue
			}
			for _, e := range s.Entries {
				if e.CIDR != nil && e.CIDR.Contains(ip) {
					return true
				}
			}
		}
	}

	return false
}