package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/J3anP/falken/scanner"
)

// Respuestas con la misma forma que la API 2.0 del NVD.

const regresshion = `{"cve":{
  "id":"CVE-2024-6387","vulnStatus":"Analyzed",
  "descriptions":[{"lang":"en","value":"A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition."}],
  "metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":8.1,"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[
    {"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionEndExcluding":"4.4"},
    {"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionStartIncluding":"8.5","versionEndExcluding":"9.8"}
  ]}]}]}}`

// Versión puntual con update ("7.2" + "p2") dentro de una configuración
// AND con una plataforma que NO es vulnerable (Ubuntu).
const userEnum = `{"cve":{
  "id":"CVE-2016-6210","vulnStatus":"Modified",
  "descriptions":[{"lang":"en","value":"sshd in OpenSSH before 7.3 allows user enumeration."}],
  "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5.9,"baseSeverity":"MEDIUM"}}]},
  "configurations":[{"nodes":[
    {"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:7.2:p2:*:*:*:*:*:*"}]},
    {"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:canonical:ubuntu_linux:16.04:*:*:*:lts:*:*:*"}]}
  ]}]}}`

const rejected = `{"cve":{"id":"CVE-2099-0001","vulnStatus":"Rejected","descriptions":[],"metrics":{},"configurations":[]}}`

// Sin techo de versión: no se puede usar.
const noUpperBound = `{"cve":{
  "id":"CVE-2099-0002","vulnStatus":"Analyzed",
  "descriptions":[{"lang":"en","value":"Unbounded."}],
  "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0"}]}]}]}}`

// Solo CVSS v2 (la severidad está fuera de cvssData) y en el catálogo KEV.
const oldKEV = `{"cve":{
  "id":"CVE-2010-0001","vulnStatus":"Analyzed","cisaExploitAdd":"2022-03-25",
  "descriptions":[{"lang":"en","value":"Old bug."}],
  "metrics":{"cvssMetricV2":[{"type":"Primary","baseSeverity":"HIGH","cvssData":{"baseScore":7.5}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionEndIncluding":"5.1"}]}]}]}}`

// Aparece en la búsqueda de OpenSSH pero lo vulnerable es otro producto.
const otherProduct = `{"cve":{
  "id":"CVE-2099-0003","vulnStatus":"Analyzed",
  "descriptions":[{"lang":"en","value":"Other product."}],
  "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.0,"baseSeverity":"CRITICAL"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:someone:openssh_gui:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0"}]}]}]}}`

// El mismo CVE de nginx llega por los dos CPEs (f5:nginx y nginx:nginx).
const nginxBug = `{"cve":{
  "id":"CVE-2013-2028","vulnStatus":"Analyzed",
  "descriptions":[{"lang":"en","value":"Stack overflow in nginx."}],
  "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.5,"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[
    {"vulnerable":true,"criteria":"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*","versionStartIncluding":"1.3.9","versionEndIncluding":"1.4.0"},
    {"vulnerable":true,"criteria":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*","versionStartIncluding":"1.3.9","versionEndIncluding":"1.4.0"}
  ]}]}]}}`

// fakeNVD responde por virtualMatchString, pagina de a 2 resultados y
// falla con 503 la primera consulta, para probar los reintentos.
type fakeNVD struct {
	mu       sync.Mutex
	requests []string
	failed   bool
}

func (f *fakeNVD) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.URL.RawQuery)
	if !f.failed {
		f.failed = true
		f.mu.Unlock()
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	f.mu.Unlock()

	var all []string
	switch r.URL.Query().Get("virtualMatchString") {
	case "cpe:2.3:a:openbsd:openssh":
		all = []string{regresshion, userEnum, rejected, noUpperBound, oldKEV, otherProduct}
	case "cpe:2.3:a:nginx:nginx", "cpe:2.3:a:f5:nginx":
		all = []string{nginxBug}
	}

	const pageSize = 2
	start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	end := start + pageSize
	if end > len(all) {
		end = len(all)
	}
	page := []string{}
	if start < len(all) {
		page = all[start:end]
	}
	io.WriteString(w, `{"resultsPerPage":`+strconv.Itoa(len(page))+`,"startIndex":`+strconv.Itoa(start)+
		`,"totalResults":`+strconv.Itoa(len(all))+`,"vulnerabilities":[`+strings.Join(page, ",")+`]}`)
}

const manualFixture = `{
  "format": 1,
  "updated": "2026-12-17",
  "signatures": [
    {"product": "openssh", "affected": [{"from": "0.0", "to": "7.2p2"}], "cves": ["CVE-2016-6210"], "note": "Enumeración de usuarios (nota curada)"}
  ]
}`

func testConfig(t *testing.T, api string) config {
	t.Helper()
	dir := t.TempDir()
	manual := filepath.Join(dir, "manual.json")
	os.WriteFile(manual, []byte(manualFixture), 0644)
	return config{
		api:         api,
		minSeverity: "HIGH",
		manualPath:  manual,
		outPath:     filepath.Join(dir, "signatures.json"),
		products: []product{
			{"openssh", []string{"openbsd:openssh"}},
			{"nginx", []string{"f5:nginx", "nginx:nginx"}},
		},
		today: "2026-12-18",
		log:   io.Discard,
	}
}

func loadOutput(t *testing.T, path string) scanner.SignatureFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scanner.ValidateSignatures(data); err != nil {
		t.Fatalf("el archivo generado no es válido para Falken: %v", err)
	}
	var f scanner.SignatureFile
	json.Unmarshal(data, &f)
	return f
}

func find(f scanner.SignatureFile, product, cve string) *scanner.Signature {
	for i, s := range f.Signatures {
		if s.Product == product && s.CVEs[0] == cve {
			return &f.Signatures[i]
		}
	}
	return nil
}

func TestGenerador(t *testing.T) {
	nvd := &fakeNVD{}
	srv := httptest.NewServer(nvd)
	defer srv.Close()
	cfg := testConfig(t, srv.URL)

	changed, err := run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("la primera corrida debería escribir el archivo")
	}
	out := loadOutput(t, cfg.outPath)

	if out.Updated != "2026-12-18" || out.Format != scanner.SupportedFormat {
		t.Errorf("cabecera = %+v", out)
	}

	// regreSSHion: dos rangos con límite superior excluyente.
	r := find(out, "openssh", "CVE-2024-6387")
	if r == nil {
		t.Fatal("falta CVE-2024-6387")
	}
	want := []scanner.VersionRange{
		{To: "4.4", ToExcl: true},
		{From: "8.5", To: "9.8", ToExcl: true},
	}
	if len(r.Affected) != 2 || r.Affected[0] != want[0] || r.Affected[1] != want[1] {
		t.Errorf("rangos = %+v, want %+v", r.Affected, want)
	}
	if r.Severity != "HIGH" || r.Score != 8.1 || r.KEV {
		t.Errorf("severidad = %s %.1f kev=%v", r.Severity, r.Score, r.KEV)
	}
	if !strings.HasPrefix(r.Note, "A security regression") || strings.Contains(r.Note, "race condition") {
		t.Errorf("la nota debería ser solo la primera oración: %q", r.Note)
	}

	// Solo CVSS v2 + KEV.
	if k := find(out, "openssh", "CVE-2010-0001"); k == nil || !k.KEV || k.Severity != "HIGH" || k.Score != 7.5 {
		t.Errorf("CVE-2010-0001 = %+v", k)
	}

	// Lo que no debe aparecer.
	for _, cve := range []string{"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"} {
		if find(out, "openssh", cve) != nil {
			t.Errorf("%s no debería estar (rechazado, sin techo u otro producto)", cve)
		}
	}

	// La firma manual va primero, conserva su nota en español y recibe la
	// severidad del NVD aunque esté por debajo del umbral (MEDIUM).
	if out.Signatures[0].CVEs[0] != "CVE-2016-6210" {
		t.Errorf("la primera firma debería ser la manual, es %v", out.Signatures[0].CVEs)
	}
	m := find(out, "openssh", "CVE-2016-6210")
	if m.Note != "Enumeración de usuarios (nota curada)" || m.Severity != "MEDIUM" || m.Score != 5.9 {
		t.Errorf("firma manual = %+v", m)
	}
	n := 0
	for _, s := range out.Signatures {
		if s.CVEs[0] == "CVE-2016-6210" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("CVE-2016-6210 aparece %d veces; la manual debería reemplazar a la del NVD", n)
	}

	// nginx: el mismo CVE por dos CPEs queda una sola vez.
	n = 0
	for _, s := range out.Signatures {
		if s.CVEs[0] == "CVE-2013-2028" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("CVE-2013-2028 aparece %d veces", n)
	}

	// Paginación (6 CVEs de a 2 = 3 páginas de OpenSSH) y el reintento
	// tras el 503 inicial: 1 fallida + 3 + 1 + 1 = 6 consultas.
	if len(nvd.requests) != 6 {
		t.Errorf("consultas al NVD = %d, want 6: %v", len(nvd.requests), nvd.requests)
	}
}

func TestFirmasGeneradasFuncionanEnFalken(t *testing.T) {
	srv := httptest.NewServer(&fakeNVD{failed: true})
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	if _, err := run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	// Aislar la configuración del usuario y cargar lo generado como
	// --cve-file, igual que lo haría Falken.
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("HOME", home)
	t.Setenv("AppData", home)
	if _, err := scanner.LoadCVESignatures(cfg.outPath); err != nil {
		t.Fatal(err)
	}
	defer scanner.LoadCVESignatures("")

	has := func(banner, cve string) bool {
		for _, h := range scanner.CorrelateCVEs(banner) {
			for _, id := range h.CVEIDs {
				if id == cve {
					return true
				}
			}
		}
		return false
	}

	tests := []struct {
		banner string
		cve    string
		want   bool
	}{
		{"SSH-2.0-OpenSSH_9.7p1", "CVE-2024-6387", true},
		{"SSH-2.0-OpenSSH_8.5p1", "CVE-2024-6387", true},
		{"SSH-2.0-OpenSSH_4.3p2", "CVE-2024-6387", true}, // por debajo de 4.4
		{"SSH-2.0-OpenSSH_9.8p1", "CVE-2024-6387", false},
		{"SSH-2.0-OpenSSH_6.0p1", "CVE-2024-6387", false},
		{"Server: nginx/1.4.0", "CVE-2013-2028", true},
		{"Server: nginx/1.4.1", "CVE-2013-2028", false},
	}
	for _, tt := range tests {
		if got := has(tt.banner, tt.cve); got != tt.want {
			t.Errorf("%q -> %s = %v, want %v", tt.banner, tt.cve, got, tt.want)
		}
	}

	// Las explotadas activamente (KEV) salen primero.
	hits := scanner.CorrelateCVEs("SSH-2.0-OpenSSH_4.3p2")
	if len(hits) < 2 || !hits[0].KEV {
		t.Errorf("la primera coincidencia debería ser la KEV: %+v", hits)
	}
}

func TestSinCambiosNoReescribe(t *testing.T) {
	srv := httptest.NewServer(&fakeNVD{failed: true})
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	if _, err := run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(cfg.outPath)

	cfg.today = "2027-01-15" // otro día, mismos datos
	changed, err := run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cfg.outPath)
	if changed || string(before) != string(after) {
		t.Error("con los mismos datos no debería reescribirse (ni cambiar la fecha)")
	}
}

func TestErroresNoDejanArchivoRoto(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusBadRequest)
	}))
	defer srv.Close()
	cfg := testConfig(t, srv.URL)
	os.WriteFile(cfg.outPath, []byte(manualFixture), 0644)

	if _, err := run(context.Background(), cfg); err == nil {
		t.Fatal("un 400 del NVD debería ser un error")
	}
	data, _ := os.ReadFile(cfg.outPath)
	if string(data) != manualFixture {
		t.Error("tras un error, el archivo existente debería quedar intacto")
	}
}

func TestSplitCPE(t *testing.T) {
	got := splitCPE(`cpe:2.3:a:vendor:prod\:uct:1.0:p1:*:*:*:*:*:*`)
	if len(got) != 13 || got[4] != "prod:uct" || got[5] != "1.0" || got[6] != "p1" {
		t.Errorf("splitCPE = %q", got)
	}
}

func TestCveLess(t *testing.T) {
	if !cveLess("CVE-2021-9999", "CVE-2021-10000") || !cveLess("CVE-2020-50000", "CVE-2021-1") {
		t.Error("el orden de CVEs debería ser numérico")
	}
}