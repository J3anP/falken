// gensigs genera scanner/signatures.json a partir de la API 2.0 del NVD
// (National Vulnerability Database del NIST) más las firmas curadas a mano
// de scanner/signatures_manual.json, y le agrega las versiones de paquete
// de Debian/Ubuntu que corrigen cada CVE (ver distro.go).
//
// Uso, desde la raíz del repo:
//
//	go run ./cmd/gensigs
//	NVD_API_KEY=tu-clave go run ./cmd/gensigs   (10 veces más rápido)
//
// Sin clave, el NVD permite 5 consultas cada 30 segundos, así que tarda un
// par de minutos. La clave es gratis: https://nvd.nist.gov/developers/request-an-api-key
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/J3anP/falken/scanner"
)

const defaultNVDAPI = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// product relaciona cómo se llama un producto en el NVD (vendor:product
// de su CPE) con cómo aparece en un banner. Solo vale la pena incluir
// productos que anuncian su versión en el banner o en headers HTTP.
type product struct {
	Banner string   // nombre en el banner, en minúsculas
	CPEs   []string // vendor:product en el NVD
}

var defaultProducts = []product{
	{"openssh", []string{"openbsd:openssh"}},
	{"dropbear", []string{"dropbear_ssh_project:dropbear_ssh"}},
	{"apache", []string{"apache:http_server"}},
	{"apache tomcat", []string{"apache:tomcat"}},
	{"nginx", []string{"f5:nginx", "nginx:nginx"}},
	{"microsoft-iis", []string{"microsoft:internet_information_services"}},
	{"lighttpd", []string{"lighttpd:lighttpd"}},
	{"php", []string{"php:php"}},
	{"openssl", []string{"openssl:openssl"}},
	{"exim", []string{"exim:exim"}},
	{"proftpd", []string{"proftpd:proftpd"}},
	{"vsftpd", []string{"beasts:vsftpd"}},
	{"samba", []string{"samba:samba"}},
}

var severityRank = map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

// config agrupa todo lo que el generador necesita; los tests la arman con
// un NVD falso y sin esperas.
type config struct {
	api         string
	apiKey      string
	minSeverity string
	manualPath  string
	outPath     string
	products    []product
	delay       time.Duration // espera entre consultas (rate limit del NVD)
	retryDelay  time.Duration // espera base entre reintentos
	today       string
	log         io.Writer

	// Datos de parches de las distribuciones; vacío = no se consultan.
	ubuntuOSV     string
	debianTracker string
}

func main() {
	cfg := config{
		apiKey:     os.Getenv("NVD_API_KEY"),
		products:   defaultProducts,
		retryDelay: 10 * time.Second,
		today:      time.Now().UTC().Format("2006-01-02"),
		log:        os.Stdout,
	}
	var only string
	flag.StringVar(&cfg.api, "api", defaultNVDAPI, "URL de la API 2.0 del NVD")
	flag.StringVar(&cfg.apiKey, "api-key", cfg.apiKey, "Clave de la API del NVD (o variable NVD_API_KEY)")
	flag.StringVar(&cfg.minSeverity, "min-severity", "HIGH", "Severidad mínima a incluir: LOW, MEDIUM, HIGH o CRITICAL")
	flag.StringVar(&cfg.manualPath, "manual", "scanner/signatures_manual.json", "Firmas curadas a mano que se mezclan con las del NVD")
	flag.StringVar(&cfg.outPath, "out", "scanner/signatures.json", "Archivo de salida")
	flag.StringVar(&only, "products", "", "Solo estos productos, separados por coma (ej. openssh,apache)")
	flag.StringVar(&cfg.ubuntuOSV, "ubuntu-osv", defaultUbuntuOSV, "Avisos OSV de Ubuntu (versiones de paquete que corrigen cada CVE)")
	flag.StringVar(&cfg.debianTracker, "debian-tracker", defaultDebianTracker, "JSON del Debian Security Tracker")
	noDistro := flag.Bool("no-distro", false, "No descargar los datos de parches de Debian/Ubuntu")
	flag.Parse()

	if *noDistro {
		cfg.ubuntuOSV, cfg.debianTracker = "", ""
	}

	cfg.minSeverity = strings.ToUpper(cfg.minSeverity)
	if severityRank[cfg.minSeverity] == 0 {
		fail("severidad inválida %q: usa LOW, MEDIUM, HIGH o CRITICAL", cfg.minSeverity)
	}
	if only != "" {
		cfg.products = filterProducts(defaultProducts, only)
		if len(cfg.products) == 0 {
			fail("ningún producto coincide con %q", only)
		}
	}

	// Con clave: 50 consultas / 30 s. Sin clave: 5 / 30 s.
	cfg.delay = 6500 * time.Millisecond
	if cfg.apiKey != "" {
		cfg.delay = 700 * time.Millisecond
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	changed, err := run(ctx, cfg)
	if err != nil {
		fail("%v", err)
	}
	if !changed {
		fmt.Fprintln(cfg.log, "Sin cambios respecto al archivo actual; no se reescribió.")
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func filterProducts(all []product, only string) []product {
	want := map[string]bool{}
	for _, p := range strings.Split(only, ",") {
		want[strings.ToLower(strings.TrimSpace(p))] = true
	}
	var out []product
	for _, p := range all {
		if want[p.Banner] {
			out = append(out, p)
		}
	}
	return out
}

// run genera el archivo y devuelve si cambió respecto al existente.
func run(ctx context.Context, cfg config) (bool, error) {
	manualData, err := os.ReadFile(cfg.manualPath)
	if err != nil {
		return false, fmt.Errorf("no se pudo leer las firmas manuales (%s): %w", cfg.manualPath, err)
	}
	if _, err := scanner.ValidateSignatures(manualData); err != nil {
		return false, fmt.Errorf("%s: %w", cfg.manualPath, err)
	}
	var manual scanner.SignatureFile
	json.Unmarshal(manualData, &manual)

	client := &http.Client{Timeout: 90 * time.Second}
	var generated []scanner.Signature
	nvdInfo := map[string]cveMeta{} // datos del NVD por CVE, para enriquecer las manuales
	first := true

	for _, p := range cfg.products {
		for _, cpe := range p.CPEs {
			if !first {
				if err := sleep(ctx, cfg.delay); err != nil {
					return false, err
				}
			}
			first = false

			vulns, err := fetchAll(ctx, client, cfg, cpe)
			if err != nil {
				return false, fmt.Errorf("%s: %w", cpe, err)
			}

			kept := 0
			for _, v := range vulns {
				sig, meta, ok := toSignature(v.CVE, p.Banner, cpe)
				if !ok {
					continue
				}
				nvdInfo[p.Banner+"|"+v.CVE.ID] = meta
				if severityRank[meta.severity] < severityRank[cfg.minSeverity] {
					continue
				}
				generated = append(generated, sig)
				kept++
			}
			fmt.Fprintf(cfg.log, "  %-45s %4d CVEs en el NVD, %4d incluidas (%s o más)\n", cpe, len(vulns), kept, cfg.minSeverity)
		}
	}

	out := merge(manual.Signatures, generated, nvdInfo)

	withFixes := 0
	if cfg.ubuntuOSV != "" || cfg.debianTracker != "" {
		withFixes = applyFixes(out, fetchDistroFixes(ctx, cfg, out))
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
	}

	file := scanner.SignatureFile{
		Format:     scanner.SupportedFormat,
		Updated:    cfg.today,
		Notice:     fmt.Sprintf("Generado por cmd/gensigs desde el NVD (severidad %s o más) + signatures_manual.json + parches de Debian/Ubuntu. No editar a mano: edita signatures_manual.json y vuelve a generar.", cfg.minSeverity),
		Signatures: out,
	}

	// Si las firmas son idénticas a las del archivo actual, se conserva la
	// fecha anterior y no se reescribe: así el workflow semanal no hace
	// commits vacíos.
	if prev, err := os.ReadFile(cfg.outPath); err == nil {
		var old scanner.SignatureFile
		if json.Unmarshal(prev, &old) == nil && sameSignatures(old, file) {
			return false, nil
		}
	}

	data, err := encode(file)
	if err != nil {
		return false, err
	}
	n, err := scanner.ValidateSignatures(data)
	if err != nil {
		return false, fmt.Errorf("el archivo generado no pasó la validación (no se escribió): %w", err)
	}

	tmp := cfg.outPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, cfg.outPath); err != nil {
		os.Remove(tmp)
		return false, err
	}

	fmt.Fprintf(cfg.log, "\n%d firmas escritas en %s (%d manuales + %d del NVD; %d con datos de parche de Debian/Ubuntu)\n", n, cfg.outPath, len(manual.Signatures), n-len(manual.Signatures), withFixes)
	return true, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// --- API del NVD -----------------------------------------------------------

type nvdResponse struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID             string `json:"id"`
	VulnStatus     string `json:"vulnStatus"`
	CISAExploitAdd string `json:"cisaExploitAdd"`
	Descriptions   []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []cvssMetric `json:"cvssMetricV40"`
		V31 []cvssMetric `json:"cvssMetricV31"`
		V30 []cvssMetric `json:"cvssMetricV30"`
		V2  []cvssMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []cpeMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type cvssMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // en CVSS v2 está aquí, no dentro de cvssData
}

type cpeMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

type nvdVuln = struct {
	CVE nvdCVE `json:"cve"`
}

// fetchAll trae todas las páginas de CVEs que afectan a vendor:product.
func fetchAll(ctx context.Context, client *http.Client, cfg config, vendorProduct string) ([]nvdVuln, error) {
	var all []nvdVuln
	start := 0
	for {
		q := url.Values{}
		q.Set("virtualMatchString", "cpe:2.3:a:"+vendorProduct)
		q.Set("resultsPerPage", "2000")
		q.Set("startIndex", strconv.Itoa(start))

		page, err := fetchPage(ctx, client, cfg, cfg.api+"?"+q.Encode())
		if err != nil {
			return nil, err
		}
		all = append(all, page.Vulnerabilities...)

		start += len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 || start >= page.TotalResults {
			return all, nil
		}
		if err := sleep(ctx, cfg.delay); err != nil {
			return nil, err
		}
	}
}

// fetchPage hace una consulta con reintentos: el NVD devuelve 403, 429 o
// 503 con frecuencia cuando está cargado o se supera el rate limit.
func fetchPage(ctx context.Context, client *http.Client, cfg config, u string) (nvdResponse, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			wait := cfg.retryDelay * time.Duration(1<<(attempt-1))
			fmt.Fprintf(cfg.log, "    reintento %d en %s (%v)\n", attempt, wait, lastErr)
			if err := sleep(ctx, wait); err != nil {
				return nvdResponse{}, err
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nvdResponse{}, err
		}
		req.Header.Set("User-Agent", "falken-gensigs")
		if cfg.apiKey != "" {
			req.Header.Set("apiKey", cfg.apiKey)
		}

		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nvdResponse{}, ctx.Err()
			}
			lastErr = err
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}

		switch {
		case resp.StatusCode == http.StatusOK:
			var page nvdResponse
			if err := json.Unmarshal(body, &page); err != nil {
				return nvdResponse{}, fmt.Errorf("respuesta del NVD ilegible: %w", err)
			}
			return page, nil
		case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			lastErr = fmt.Errorf("el NVD respondió %s", resp.Status)
		default:
			return nvdResponse{}, fmt.Errorf("el NVD respondió %s", resp.Status)
		}
	}
	return nvdResponse{}, fmt.Errorf("sin respuesta válida tras 5 intentos: %w", lastErr)
}

// --- Conversión NVD -> firma ----------------------------------------------

type cveMeta struct {
	severity string
	score    float64
	kev      bool
}

// toSignature convierte un CVE del NVD en una firma para el producto dado.
// Devuelve ok=false si el CVE no tiene rangos utilizables para él.
func toSignature(c nvdCVE, banner, vendorProduct string) (scanner.Signature, cveMeta, bool) {
	if strings.EqualFold(c.VulnStatus, "Rejected") {
		return scanner.Signature{}, cveMeta{}, false
	}

	ranges := rangesFor(c, vendorProduct)
	if len(ranges) == 0 {
		return scanner.Signature{}, cveMeta{}, false
	}

	meta := severityOf(c)
	meta.kev = c.CISAExploitAdd != ""

	return scanner.Signature{
		Product:  banner,
		Affected: ranges,
		CVEs:     []string{c.ID},
		Note:     summary(c),
		Severity: meta.severity,
		Score:    meta.score,
		KEV:      meta.kev,
	}, meta, true
}

// rangesFor extrae los rangos de versiones vulnerables de vendor:product.
// Ignora las entradas de plataforma (vulnerable=false, p. ej. "corre sobre
// Windows") y las que no tienen techo de versión, porque marcarían como
// vulnerable cualquier versión futura.
func rangesFor(c nvdCVE, vendorProduct string) []scanner.VersionRange {
	var out []scanner.VersionRange
	seen := map[scanner.VersionRange]bool{}

	for _, cfg := range c.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				f := splitCPE(m.Criteria)
				if len(f) < 7 || f[2] != "a" || f[3]+":"+f[4] != vendorProduct {
					continue
				}

				var r scanner.VersionRange
				ver, upd := f[5], f[6]
				if ver != "*" && ver != "-" && ver != "" {
					// Versión puntual: "7.2" + update "p2" -> "7.2p2".
					v := ver
					if upd != "*" && upd != "-" && upd != "" {
						v += upd
					}
					r = scanner.VersionRange{From: v, To: v}
				} else {
					switch {
					case m.VersionEndExcluding != "":
						r.To, r.ToExcl = m.VersionEndExcluding, true
					case m.VersionEndIncluding != "":
						r.To = m.VersionEndIncluding
					default:
						continue // sin techo: no se puede usar
					}
					switch {
					case m.VersionStartExcluding != "":
						r.From, r.FromExcl = m.VersionStartExcluding, true
					case m.VersionStartIncluding != "":
						r.From = m.VersionStartIncluding
					}
				}

				if !scanner.IsValidVersion(r.To) || (r.From != "" && !scanner.IsValidVersion(r.From)) {
					continue
				}
				if seen[r] {
					continue
				}
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// splitCPE separa un CPE 2.3 por ':' respetando los ':' escapados ("\:")
// y quita los escapes de cada campo.
func splitCPE(s string) []string {
	var fields []string
	var cur strings.Builder
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == ':':
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(fields, cur.String())
}

// severityOf usa la métrica más moderna disponible, prefiriendo la del NVD
// (Primary) a la del fabricante (Secondary): CVSS 4.0 > 3.1 > 3.0 > 2.0.
func severityOf(c nvdCVE) cveMeta {
	for _, metrics := range [][]cvssMetric{c.Metrics.V40, c.Metrics.V31, c.Metrics.V30, c.Metrics.V2} {
		if len(metrics) == 0 {
			continue
		}
		best := metrics[0]
		for _, m := range metrics {
			if m.Type == "Primary" {
				best = m
				break
			}
		}
		sev := best.CVSSData.BaseSeverity
		if sev == "" {
			sev = best.BaseSeverity
		}
		return cveMeta{severity: strings.ToUpper(sev), score: best.CVSSData.BaseScore}
	}
	return cveMeta{}
}

// summary toma la primera oración de la descripción en inglés, recortada.
func summary(c nvdCVE) string {
	var desc string
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			desc = d.Value
			break
		}
	}
	desc = strings.Join(strings.Fields(desc), " ")
	if i := strings.Index(desc, ". "); i > 0 {
		desc = desc[:i+1]
	}
	if r := []rune(desc); len(r) > 200 {
		desc = string(r[:197]) + "..."
	}
	return desc
}

// --- Mezcla y salida -------------------------------------------------------

// merge pone primero las firmas manuales (notas en español, casos
// especiales) y les agrega severidad/score/KEV del NVD si no los tienen.
// Las firmas del NVD de un CVE que ya está en las manuales se descartan.
func merge(manual, generated []scanner.Signature, nvdInfo map[string]cveMeta) []scanner.Signature {
	covered := map[string]bool{}
	out := make([]scanner.Signature, 0, len(manual)+len(generated))

	for _, s := range manual {
		for _, id := range s.CVEs {
			covered[s.Product+"|"+id] = true
			if meta, ok := nvdInfo[s.Product+"|"+id]; ok {
				if s.Severity == "" {
					s.Severity = meta.severity
				}
				if s.Score < meta.score {
					s.Score = meta.score
				}
				s.KEV = s.KEV || meta.kev
			}
		}
		out = append(out, s)
	}

	var extra []scanner.Signature
	for _, s := range generated {
		key := s.Product + "|" + s.CVEs[0]
		if covered[key] {
			continue
		}
		covered[key] = true // el mismo CVE puede venir de dos CPEs (nginx)
		extra = append(extra, s)
	}

	// Orden estable: el archivo cambia solo cuando cambian los datos, y
	// los diffs en git se pueden leer.
	sort.Slice(extra, func(i, j int) bool {
		if extra[i].Product != extra[j].Product {
			return extra[i].Product < extra[j].Product
		}
		return cveLess(extra[i].CVEs[0], extra[j].CVEs[0])
	})
	return append(out, extra...)
}

// cveLess ordena CVE-2021-9999 antes que CVE-2021-10000.
func cveLess(a, b string) bool {
	pa, pb := strings.Split(a, "-"), strings.Split(b, "-")
	if len(pa) == 3 && len(pb) == 3 {
		ya, _ := strconv.Atoi(pa[1])
		yb, _ := strconv.Atoi(pb[1])
		if ya != yb {
			return ya < yb
		}
		na, _ := strconv.Atoi(pa[2])
		nb, _ := strconv.Atoi(pb[2])
		if na != nb {
			return na < nb
		}
	}
	return a < b
}

func sameSignatures(a, b scanner.SignatureFile) bool {
	ja, err1 := json.Marshal(a.Signatures)
	jb, err2 := json.Marshal(b.Signatures)
	return err1 == nil && err2 == nil && bytes.Equal(ja, jb)
}

func encode(f scanner.SignatureFile) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return nil, err
	}
	if buf.Len() == 0 {
		return nil, errors.New("salida vacía")
	}
	return buf.Bytes(), nil
}