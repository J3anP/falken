package scanner

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// signatures.json viaja dentro del binario: Falken funciona sin internet
// con las firmas que tenía al compilarse. --update-cves descarga una
// versión más nueva desde el repo sin tener que recompilar.
//
// Ese archivo lo genera cmd/gensigs (NVD + signatures_manual.json): no se
// edita a mano.
//
//go:embed signatures.json
var embeddedSignatures []byte

// DefaultCVESource es de donde --update-cves descarga las firmas.
const DefaultCVESource = "https://raw.githubusercontent.com/J3anP/falken/main/scanner/signatures.json"

// SupportedFormat es la versión del formato de signatures.json que
// entiende este binario. Si el archivo remoto usa uno más nuevo, hay que
// actualizar Falken.
const SupportedFormat = 1

// staleAfterDays: a partir de esta antigüedad se sugiere --update-cves.
const staleAfterDays = 90

// CVEMatch es una coincidencia que se muestra en terminal, JSON e informe.
// Confidence dice qué tan probable es que aplique (ver confidence.go) y
// Reason por qué; Evidence es el texto donde se encontró la versión.
type CVEMatch struct {
	CVEIDs     []string `json:"cve_ids"`
	Note       string   `json:"note"`
	Severity   string   `json:"severity,omitempty"`
	Score      float64  `json:"score,omitempty"`
	KEV        bool     `json:"kev,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Evidence   string   `json:"evidence,omitempty"`
}

// Discarded indica si la coincidencia se descartó por un parche de la
// distribución.
func (m CVEMatch) Discarded() bool { return m.Confidence == ConfidenceDiscarded }

// VersionRange es un rango de versiones afectadas. From y To son
// inclusivos salvo que FromExcl/ToExcl digan lo contrario (así vienen del
// NVD: "versionEndExcluding"). From vacío significa "sin mínimo". Acepta
// sufijos como "1.0.1f" o "9.7p1".
type VersionRange struct {
	From     string `json:"from,omitempty"`
	FromExcl bool   `json:"from_excl,omitempty"`
	To       string `json:"to"`
	ToExcl   bool   `json:"to_excl,omitempty"`
}

// Signature asocia un producto y sus versiones afectadas con CVEs.
type Signature struct {
	Product  string         `json:"product"`
	Affected []VersionRange `json:"affected"`
	CVEs     []string       `json:"cves"`
	Note     string         `json:"note"`
	Severity string         `json:"severity,omitempty"`
	Score    float64        `json:"score,omitempty"`
	KEV      bool           `json:"kev,omitempty"`
	// Fixed: por distribución ("debian", "ubuntu"), las versiones de
	// paquete que corrigen el CVE en cada versión del sistema, sin epoch
	// (ej. "8.9p1-3ubuntu0.10"). Lo llena cmd/gensigs.
	Fixed map[string][]string `json:"fixed,omitempty"`

	re     *regexp.Regexp
	ranges []compiledRange
}

// SignatureFile es el formato completo de signatures.json.
type SignatureFile struct {
	Format     int         `json:"format"`
	Updated    string      `json:"updated"`
	Notice     string      `json:"notice,omitempty"`
	Signatures []Signature `json:"signatures"`
}

type compiledRange struct {
	hasFrom  bool
	from     version
	fromExcl bool
	to       version
	toExcl   bool
}

func (r compiledRange) contains(v version) bool {
	if r.hasFrom {
		c := compareVersions(v, r.from)
		if c < 0 || (c == 0 && r.fromExcl) {
			return false
		}
	}
	c := compareVersions(v, r.to)
	return c < 0 || (c == 0 && !r.toExcl)
}

// CVEDBInfo describe qué base de firmas quedó cargada.
type CVEDBInfo struct {
	Count   int    // firmas activas en total
	Extra   int    // cuántas vienen de --cve-file
	Updated string // fecha de la base (AAAA-MM-DD)
	Source  string // de dónde salió la base
	Warning string // problema no fatal (ej. archivo descargado corrupto)
}

// AgeDays devuelve cuántos días tiene la base, o -1 si la fecha no se
// puede leer.
func (i CVEDBInfo) AgeDays() int {
	t, err := time.Parse("2006-01-02", i.Updated)
	if err != nil {
		return -1
	}
	return int(time.Since(t).Hours() / 24)
}

// Stale indica si conviene sugerir --update-cves.
func (i CVEDBInfo) Stale() bool {
	return i.AgeDays() > staleAfterDays
}

var activeSignatures []Signature

func init() {
	sf, err := parseSignatures(embeddedSignatures)
	if err != nil {
		panic("scanner/signatures.json integrado es inválido: " + err.Error())
	}
	activeSignatures = sf.Signatures
}

// ValidateSignatures revisa un archivo de firmas completo y devuelve
// cuántas tiene. La usan el generador y los tests.
func ValidateSignatures(data []byte) (int, error) {
	sf, err := parseSignatures(data)
	return len(sf.Signatures), err
}

// IsValidVersion indica si una versión se puede comparar ("2.4.49",
// "1.0.1f", "9.7p1").
func IsValidVersion(s string) bool {
	_, ok := parseVersion(s)
	return ok
}

// productRegex reconoce el producto como palabra completa, seguido de un
// separador y la versión: "Apache/2.4.49", "OpenSSH_9.6p1", "vsFTPd
// 2.3.4", "Microsoft-IIS/6.0", "Exim 4.91", "dropbear_2020.81".
func productRegex(product string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^a-z0-9])` + regexp.QuoteMeta(product) + `[\s/_-]v?(\d+(?:\.\d+)*[a-z0-9]*)`)
}

// parseSignatures valida un archivo de firmas y compila sus patrones.
// Se usa para el archivo integrado, el descargado y el de --cve-file, así
// que un archivo roto nunca llega a usarse.
func parseSignatures(data []byte) (SignatureFile, error) {
	var sf SignatureFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return sf, fmt.Errorf("JSON inválido: %w", err)
	}
	if sf.Format > SupportedFormat {
		return sf, fmt.Errorf("el archivo usa el formato %d y esta versión de Falken solo entiende hasta el %d; actualiza Falken", sf.Format, SupportedFormat)
	}
	if len(sf.Signatures) == 0 {
		return sf, errors.New("no contiene firmas")
	}

	regexes := map[string]*regexp.Regexp{}
	for i := range sf.Signatures {
		s := &sf.Signatures[i]
		s.Product = strings.ToLower(strings.TrimSpace(s.Product))
		if s.Product == "" || len(s.CVEs) == 0 || len(s.Affected) == 0 {
			return sf, fmt.Errorf("firma %d incompleta: necesita product, affected y cves", i+1)
		}

		if regexes[s.Product] == nil {
			regexes[s.Product] = productRegex(s.Product)
		}
		s.re = regexes[s.Product]

		for d, list := range s.Fixed {
			if distroNames[d] == "" {
				return sf, fmt.Errorf("firma %d (%s): distribución desconocida en 'fixed': %q", i+1, s.Product, d)
			}
			for _, v := range list {
				if strings.TrimSpace(v) == "" {
					return sf, fmt.Errorf("firma %d (%s): versión vacía en 'fixed.%s'", i+1, s.Product, d)
				}
			}
		}

		for _, r := range s.Affected {
			cr, err := compileRange(r)
			if err != nil {
				return sf, fmt.Errorf("firma %d (%s %s): %w", i+1, s.Product, strings.Join(s.CVEs, ","), err)
			}
			s.ranges = append(s.ranges, cr)
		}
	}
	return sf, nil
}

func compileRange(r VersionRange) (compiledRange, error) {
	var cr compiledRange
	to, ok := parseVersion(r.To)
	if !ok {
		return cr, fmt.Errorf("versión 'to' inválida: %q", r.To)
	}
	cr.to, cr.toExcl = to, r.ToExcl

	if r.From == "" {
		if r.FromExcl {
			return cr, errors.New("'from_excl' sin 'from'")
		}
		return cr, nil
	}
	from, ok := parseVersion(r.From)
	if !ok {
		return cr, fmt.Errorf("versión 'from' inválida: %q", r.From)
	}
	cr.hasFrom, cr.from, cr.fromExcl = true, from, r.FromExcl

	c := compareVersions(from, to)
	if c > 0 || (c == 0 && (r.FromExcl || r.ToExcl)) {
		return cr, fmt.Errorf("rango vacío: %q a %q", r.From, r.To)
	}
	return cr, nil
}

// CorrelateCVEs busca, en las evidencias de un servicio (banner, headers
// HTTP, metadatos de la página), productos cuya versión cae en un rango
// con CVEs públicos, y le asigna a cada coincidencia un nivel de
// confianza. Devuelve primero las de mayor confianza; dentro de cada
// nivel, las del catálogo KEV de CISA y luego por puntaje. Las
// descartadas por parche de la distribución van al final.
// Que no haya coincidencia NO significa que el servicio no sea vulnerable.
func CorrelateCVEs(evidence ...string) []CVEMatch {
	seen := map[string]bool{}
	var hits []CVEMatch

	for _, ev := range evidence {
		ev = strings.TrimSpace(ev)
		if ev == "" {
			continue
		}
		lower := strings.ToLower(ev)
		marker := distroMarkerRe.MatchString(lower)

		// Las versiones encontradas por producto se calculan una sola vez:
		// con cientos de firmas del mismo producto, esto evita repetir la
		// misma búsqueda en el texto.
		found := map[*regexp.Regexp][]versionHit{}

		for _, sig := range activeSignatures {
			versions, ok := found[sig.re]
			if !ok {
				versions = findVersions(sig.re, lower)
				found[sig.re] = versions
			}

			for _, hit := range versions {
				if !sig.affects(hit.v) {
					continue
				}
				key := strings.Join(sig.CVEs, ",")
				if seen[key] {
					break
				}
				seen[key] = true
				conf, reason := sig.assess(hit, marker)
				hits = append(hits, CVEMatch{
					CVEIDs: sig.CVEs, Note: sig.Note, Severity: sig.Severity, Score: sig.Score, KEV: sig.KEV,
					Confidence: conf, Reason: reason, Evidence: ev,
				})
				break
			}
		}
	}

	sort.SliceStable(hits, func(i, j int) bool {
		ri, rj := confidenceRank(hits[i].Confidence), confidenceRank(hits[j].Confidence)
		if ri != rj {
			return ri < rj
		}
		if hits[i].KEV != hits[j].KEV {
			return hits[i].KEV
		}
		return hits[i].Score > hits[j].Score
	})
	return hits
}

// findVersions devuelve cada versión del producto que aparece en el texto,
// con la revisión de paquete de Debian/Ubuntu si viene a continuación.
func findVersions(re *regexp.Regexp, lower string) []versionHit {
	var out []versionHit
	for _, idx := range re.FindAllStringSubmatchIndex(lower, -1) {
		raw := lower[idx[2]:idx[3]]
		v, ok := parseVersion(raw)
		if !ok {
			continue
		}
		hit := versionHit{v: v}
		hit.distro, hit.pkg = parseDistroRevision(raw, lower[idx[3]:])
		out = append(out, hit)
	}
	return out
}

func (s Signature) affects(v version) bool {
	for _, r := range s.ranges {
		if r.contains(v) {
			return true
		}
	}
	return false
}

// version separa "1.0.1f" en [1 0 1] + "f", o "9.7p1" en [9 7] + "p1".
type version struct {
	nums   []int
	suffix string
}

var versionRe = regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z0-9]*)$`)

func parseVersion(s string) (version, bool) {
	m := versionRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if m == nil {
		return version{}, false
	}
	var v version
	for _, part := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return version{}, false
		}
		v.nums = append(v.nums, n)
	}
	v.suffix = m[2]
	return v, true
}

// compareVersions compara número a número (rellenando con ceros, así
// "4.7" == "4.7.0") y, si empatan, por sufijo: "" < "a" < "f", "p1" < "p2".
func compareVersions(a, b version) int {
	n := len(a.nums)
	if len(b.nums) > n {
		n = len(b.nums)
	}
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(a.nums) {
			x = a.nums[i]
		}
		if i < len(b.nums) {
			y = b.nums[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return strings.Compare(a.suffix, b.suffix)
}

// UserSignaturesPath es donde --update-cves guarda las firmas descargadas:
// ~/.config/falken/ en Linux, %AppData%\falken\ en Windows y
// ~/Library/Application Support/falken/ en Mac.
func UserSignaturesPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "falken", "signatures.json")
}

// LoadCVESignatures arma la base activa: usa la descargada con
// --update-cves si es igual o más nueva que la integrada en el binario, y
// le suma las firmas propias de extraPath (--cve-file), si se pasó.
func LoadCVESignatures(extraPath string) (CVEDBInfo, error) {
	base, _ := parseSignatures(embeddedSignatures)
	info := CVEDBInfo{Source: "integradas en el binario"}

	if p := UserSignaturesPath(); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			sf, err := parseSignatures(data)
			switch {
			case err != nil:
				info.Warning = fmt.Sprintf("las firmas descargadas en %s están dañadas (%v); se usan las integradas. Corre --update-cves de nuevo", p, err)
			case sf.Updated >= base.Updated:
				base = sf
				info.Source = p
			}
		}
	}

	sigs := append([]Signature(nil), base.Signatures...)
	info.Updated = base.Updated

	if extraPath != "" {
		data, err := os.ReadFile(extraPath)
		if err != nil {
			return info, fmt.Errorf("no se pudo leer %s: %w", extraPath, err)
		}
		sf, err := parseSignatures(data)
		if err != nil {
			return info, fmt.Errorf("%s: %w", extraPath, err)
		}
		sigs = append(sigs, sf.Signatures...)
		info.Extra = len(sf.Signatures)
	}

	activeSignatures = sigs
	info.Count = len(sigs)
	return info, nil
}

// UpdateCVESignatures descarga el archivo de firmas desde source, lo
// valida completo y solo entonces reemplaza la copia local. Si algo falla
// (sin red, 404, JSON roto), la copia anterior queda intacta.
func UpdateCVESignatures(ctx context.Context, source string) (CVEDBInfo, error) {
	client := &http.Client{Timeout: 60 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return CVEDBInfo{}, err
	}
	req.Header.Set("User-Agent", "falken-cve-updater")

	resp, err := client.Do(req)
	if err != nil {
		return CVEDBInfo{}, fmt.Errorf("no se pudo descargar %s: %w", source, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return CVEDBInfo{}, fmt.Errorf("%s respondió %s", source, resp.Status)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 50<<20))
	if err != nil {
		return CVEDBInfo{}, fmt.Errorf("error leyendo la descarga: %w", err)
	}

	sf, err := parseSignatures(data)
	if err != nil {
		return CVEDBInfo{}, fmt.Errorf("el archivo descargado no es válido: %w", err)
	}

	dest := UserSignaturesPath()
	if dest == "" {
		return CVEDBInfo{}, errors.New("no se encontró la carpeta de configuración del usuario")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return CVEDBInfo{}, err
	}

	// Escritura atómica: si se corta a la mitad, no queda un archivo roto.
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return CVEDBInfo{}, err
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		return CVEDBInfo{}, err
	}

	return CVEDBInfo{Count: len(sf.Signatures), Updated: sf.Updated, Source: dest}, nil
}