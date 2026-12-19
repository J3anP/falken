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
	"strconv"
	"strings"
	"time"
)

// signatures.json viaja dentro del binario: Falken funciona sin internet
// con las firmas que tenía al compilarse. --update-cves descarga una
// versión más nueva desde el repo sin tener que recompilar.
//
//go:embed signatures.json
var embeddedSignatures []byte

// DefaultCVESource es de donde --update-cves descarga las firmas.
const DefaultCVESource = "https://raw.githubusercontent.com/J3anP/falken/main/scanner/signatures.json"

// supportedFormat es la versión del formato de signatures.json que
// entiende este binario. Si el archivo remoto usa uno más nuevo, hay que
// actualizar Falken.
const supportedFormat = 1

// staleAfterDays: a partir de esta antigüedad se sugiere --update-cves.
const staleAfterDays = 90

// CVEMatch es la forma que se expone hacia afuera (JSON, terminal).
type CVEMatch struct {
	CVEIDs []string `json:"cve_ids"`
	Note   string   `json:"note"`
}

// VersionRange es un rango de versiones afectadas, inclusive en ambos
// extremos. Acepta sufijos como "1.0.1f" o "9.7p1".
type VersionRange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type cveSignature struct {
	Product  string         `json:"product"`
	Affected []VersionRange `json:"affected"`
	CVEs     []string       `json:"cves"`
	Note     string         `json:"note"`

	re     *regexp.Regexp
	ranges [][2]version
}

type signatureFile struct {
	Format     int            `json:"format"`
	Updated    string         `json:"updated"`
	Signatures []cveSignature `json:"signatures"`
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

var activeSignatures []cveSignature

func init() {
	sf, err := parseSignatures(embeddedSignatures)
	if err != nil {
		panic("scanner/signatures.json integrado es inválido: " + err.Error())
	}
	activeSignatures = sf.Signatures
}

// parseSignatures valida un archivo de firmas y compila sus patrones.
// Se usa tanto para el archivo integrado como para el descargado y el
// de --cve-file, así que un archivo roto nunca llega a usarse.
func parseSignatures(data []byte) (signatureFile, error) {
	var sf signatureFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return sf, fmt.Errorf("JSON inválido: %w", err)
	}
	if sf.Format > supportedFormat {
		return sf, fmt.Errorf("el archivo usa el formato %d y esta versión de Falken solo entiende hasta el %d; actualiza Falken", sf.Format, supportedFormat)
	}
	if len(sf.Signatures) == 0 {
		return sf, errors.New("no contiene firmas")
	}

	for i := range sf.Signatures {
		s := &sf.Signatures[i]
		s.Product = strings.ToLower(strings.TrimSpace(s.Product))
		if s.Product == "" || len(s.CVEs) == 0 || len(s.Affected) == 0 {
			return sf, fmt.Errorf("firma %d incompleta: necesita product, affected y cves", i+1)
		}

		// Producto como palabra completa, seguido de un separador y la
		// versión: "Apache/2.4.49", "OpenSSH_9.6p1", "vsFTPd 2.3.4",
		// "Microsoft-IIS/6.0", "Exim 4.91".
		s.re = regexp.MustCompile(`(?:^|[^a-z0-9])` + regexp.QuoteMeta(s.Product) + `[\s/_-]v?(\d+(?:\.\d+)*[a-z0-9]*)`)

		for _, r := range s.Affected {
			from, ok1 := parseVersion(r.From)
			to, ok2 := parseVersion(r.To)
			if !ok1 || !ok2 {
				return sf, fmt.Errorf("firma %d (%s): rango de versiones inválido %q - %q", i+1, s.Product, r.From, r.To)
			}
			if compareVersions(from, to) > 0 {
				return sf, fmt.Errorf("firma %d (%s): 'from' (%s) es mayor que 'to' (%s)", i+1, s.Product, r.From, r.To)
			}
			s.ranges = append(s.ranges, [2]version{from, to})
		}
	}
	return sf, nil
}

// CorrelateCVEs busca, dentro de un banner ya detectado por -sV, productos
// cuya versión cae en un rango con CVEs públicos conocidos. Que no haya
// coincidencia NO significa que el servicio no sea vulnerable: solo que
// esa versión no está en la base de firmas.
func CorrelateCVEs(banner string) []CVEMatch {
	if banner == "" {
		return nil
	}
	lower := strings.ToLower(banner)

	var hits []CVEMatch
	for _, sig := range activeSignatures {
		if sig.matches(lower) {
			hits = append(hits, CVEMatch{CVEIDs: sig.CVEs, Note: sig.Note})
		}
	}
	return hits
}

func (s cveSignature) matches(lowerBanner string) bool {
	for _, m := range s.re.FindAllStringSubmatch(lowerBanner, -1) {
		v, ok := parseVersion(m[1])
		if !ok {
			continue
		}
		for _, r := range s.ranges {
			if compareVersions(v, r[0]) >= 0 && compareVersions(v, r[1]) <= 0 {
				return true
			}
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

	sigs := append([]cveSignature(nil), base.Signatures...)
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
	client := &http.Client{Timeout: 20 * time.Second}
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

	data, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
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