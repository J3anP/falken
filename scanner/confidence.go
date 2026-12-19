package scanner

import (
	"fmt"
	"regexp"
	"strings"
)

// Niveles de confianza de una coincidencia por versión.
//
// La versión de un banner no siempre dice si el servicio es vulnerable:
// Debian, Ubuntu, Red Hat y otras distribuciones aplican los parches de
// seguridad sin cambiar el número de versión original ("backports"). Por
// eso cada coincidencia lleva un nivel según lo que el banner permite
// saber:
//
//   - alta: compilación oficial sin marca de distribución, o paquete de
//     Debian/Ubuntu cuya revisión es anterior a la que corrige el CVE.
//   - media: paquete de Debian/Ubuntu con revisión visible, pero sin datos
//     de parche para esa versión.
//   - baja: hay marca de distribución pero no revisión ("Apache/2.4.52
//     (Ubuntu)", "(CentOS)"): puede estar parcheado, hay que validar.
//   - descartado: la revisión del paquete es igual o posterior a la que
//     corrige el CVE según Debian/Ubuntu.
const (
	ConfidenceHigh      = "alta"
	ConfidenceMedium    = "media"
	ConfidenceLow       = "baja"
	ConfidenceDiscarded = "descartado"
)

func confidenceRank(c string) int {
	switch c {
	case ConfidenceHigh:
		return 0
	case ConfidenceMedium:
		return 1
	case ConfidenceLow:
		return 2
	case ConfidenceDiscarded:
		return 3
	}
	return 1
}

// Distribuciones cuyas revisiones de paquete se pueden comparar con los
// datos de seguridad que descarga cmd/gensigs.
const (
	DistroDebian = "debian"
	DistroUbuntu = "ubuntu"
)

var distroNames = map[string]string{DistroDebian: "Debian", DistroUbuntu: "Ubuntu"}

// distroRevisionRe reconoce la revisión del paquete justo después de la
// versión: "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "OpenSSH_9.2p1
// Debian-2+deb12u3" o "PHP/8.1.2-1ubuntu2.14".
var distroRevisionRe = regexp.MustCompile(`^(?:\s+(ubuntu|debian)-|-)([0-9][0-9a-z.+~]*)`)

// distroMarkerRe detecta una distribución en cualquier parte del texto,
// aunque no traiga revisión: "(Ubuntu)", "(CentOS)", "el8", "+deb11u5".
var distroMarkerRe = regexp.MustCompile(`ubuntu|debian|raspbian|red ?hat|centos|fedora|rhel|almalinux|rocky|suse|amazon|\.el[5-9]|\bel[5-9]\b|\+deb\d|deb\d+u\d+`)

// versionHit es una versión encontrada en una evidencia, con la revisión
// del paquete de la distribución si el banner la trae.
type versionHit struct {
	v      version
	distro string // DistroDebian, DistroUbuntu o ""
	pkg    string // versión completa del paquete: "8.9p1-3ubuntu0.10"
}

// parseDistroRevision mira el texto que sigue a la versión y devuelve la
// distribución y la versión completa del paquete, si las hay.
func parseDistroRevision(upstream, rest string) (distro, pkg string) {
	m := distroRevisionRe.FindStringSubmatch(rest)
	if m == nil {
		return "", ""
	}
	label, rev := m[1], m[2]
	switch {
	case label != "":
		distro = label
	case strings.Contains(rev, "ubuntu"):
		distro = DistroUbuntu
	case strings.Contains(rev, "deb"):
		distro = DistroDebian
	default:
		return "", ""
	}
	return distro, upstream + "-" + rev
}

// assess decide la confianza de una coincidencia. marker indica si la
// evidencia menciona una distribución en cualquier parte.
func (s Signature) assess(hit versionHit, marker bool) (confidence, reason string) {
	if hit.distro != "" {
		name := distroNames[hit.distro]
		fixed := closestFixed(s.Fixed[hit.distro], hit.pkg)
		switch {
		case fixed == "":
			return ConfidenceMedium, fmt.Sprintf("paquete de %s %s: sin datos de parche para esta versión, validar", name, hit.pkg)
		case CompareDebVersions(hit.pkg, fixed) >= 0:
			return ConfidenceDiscarded, fmt.Sprintf("parcheado por %s (corregido en %s, detectado %s)", name, fixed, hit.pkg)
		default:
			return ConfidenceHigh, fmt.Sprintf("paquete de %s %s anterior al parche %s", name, hit.pkg, fixed)
		}
	}
	if marker {
		return ConfidenceLow, "versión de distribución: puede tener el parche aplicado sin cambiar el número, validar"
	}
	return ConfidenceHigh, ""
}

// closestFixed elige, entre las versiones corregidas de una distribución,
// la que corresponde a la misma versión original del paquete detectado
// (cada versión del sistema empaqueta una distinta). Si hay más de una,
// la más parecida.
func closestFixed(fixed []string, pkg string) string {
	up := debUpstream(pkg)
	best, bestLen := "", -1
	for _, f := range fixed {
		if !strings.EqualFold(debUpstream(f), up) {
			continue
		}
		if n := commonPrefix(f, pkg); n > bestLen {
			best, bestLen = f, n
		}
	}
	return best
}

func debUpstream(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[:i]
	}
	return v
}

func commonPrefix(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

// CompareDebVersions compara versiones de paquetes Debian/Ubuntu
// ("[epoch:]upstream[-revision]") con el mismo algoritmo que dpkg:
// devuelve -1, 0 o 1.
func CompareDebVersions(a, b string) int {
	ea, ua, ra := splitDeb(a)
	eb, ub, rb := splitDeb(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

func splitDeb(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		for _, c := range v[:i] {
			if c < '0' || c > '9' {
				break
			}
			epoch = epoch*10 + int(c-'0')
		}
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// debOrder: "~" ordena antes que todo (incluso el final de la cadena),
// las letras antes que los demás símbolos.
func debOrder(c byte) int {
	switch {
	case isDigit(c):
		return 0
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	case c == '~':
		return -1
	default:
		return int(c) + 256
	}
}

func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := 0, 0
			if i < len(a) {
				ac = debOrder(a[i])
			}
			if j < len(b) {
				bc = debOrder(b[j])
			}
			if ac != bc {
				if ac < bc {
					return -1
				}
				return 1
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		firstDiff := 0
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if firstDiff == 0 {
				firstDiff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			if firstDiff < 0 {
				return -1
			}
			return 1
		}
	}
	return 0
}