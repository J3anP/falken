package scanner

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

// maxCIDRHosts limita cuántos hosts se expanden de un solo rango CIDR,
// para evitar que un typo (ej. /8 en vez de /28) dispare un escaneo de
// millones de direcciones por accidente.
const maxCIDRHosts = 65536

// LoadTargetsFile lee una lista de objetivos desde un archivo, uno por
// línea (patrón -tL, igual que Nmap/ffuf). Ignora líneas vacías y
// comentarios (#).
func LoadTargetsFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("no se pudo abrir el archivo de targets: %w", err)
	}
	defer f.Close()

	var targets []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("el archivo de targets no tiene entradas válidas")
	}
	return targets, nil
}

// ExpandTarget convierte una entrada de target en una o más IPs a escanear.
// Si no es un rango CIDR (no contiene "/"), la devuelve tal cual (IP o
// dominio). Si es un rango CIDR IPv4, lo expande a todas las IPs host del
// rango, excluyendo network/broadcast cuando el rango tiene más de 2 hosts.
func ExpandTarget(target string) ([]string, error) {
	if !strings.Contains(target, "/") {
		return []string{target}, nil
	}

	ip, ipnet, err := net.ParseCIDR(target)
	if err != nil {
		return nil, fmt.Errorf("rango CIDR inválido %q: %w", target, err)
	}
	if ip.To4() == nil {
		return nil, fmt.Errorf("expansión de CIDR IPv6 no soportada todavía: %q", target)
	}

	var ips []string
	for cur := cloneIP(ipnet.IP); ipnet.Contains(cur); incIP(cur) {
		ips = append(ips, cur.String())
		if len(ips) > maxCIDRHosts {
			return nil, fmt.Errorf("el rango %q tiene más de %d hosts; usa un rango más chico", target, maxCIDRHosts)
		}
	}

	// Si el rango tiene más de 2 hosts posibles, quitamos network y
	// broadcast (no tiene sentido escanearlos).
	ones, bits := ipnet.Mask.Size()
	if bits-ones >= 2 && len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}

	if len(ips) == 0 {
		return nil, fmt.Errorf("el rango %q no contiene hosts escaneables", target)
	}
	return ips, nil
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

func cloneIP(ip net.IP) net.IP {
	dup := make(net.IP, len(ip))
	copy(dup, ip)
	return dup
}