package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
)

func TestCompareDebVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"8.9p1-3ubuntu0.10", "8.9p1-3ubuntu0.10", 0},
		{"8.9p1-3ubuntu0.1", "8.9p1-3ubuntu0.10", -1},
		{"8.9p1-3ubuntu0.11", "8.9p1-3ubuntu0.10", 1},
		{"8.9p1-3ubuntu0.9", "8.9p1-3ubuntu0.10", -1},
		{"9.2p1-2+deb12u3", "9.2p1-2+deb12u2", 1},
		{"9.2p1-2", "9.2p1-2+deb12u3", -1},
		{"1:9.2p1-2+deb12u3", "9.2p1-2+deb12u3", 1}, // epoch
		{"1.0~rc1-1", "1.0-1", -1},                  // ~ va antes que nada
		{"7.2p2-4ubuntu2.8", "7.2p2-4ubuntu2.10+esm3", -1},
		{"7.2p2-4ubuntu2.10+esm3", "7.2p2-4ubuntu2.10", 1},
		{"2.4.52-1ubuntu4.12", "2.4.52-1ubuntu4.3", 1},
	}
	for _, tt := range tests {
		if got := CompareDebVersions(tt.a, tt.b); got != tt.want {
			t.Errorf("CompareDebVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
		if got := CompareDebVersions(tt.b, tt.a); got != -tt.want {
			t.Errorf("CompareDebVersions(%q, %q) = %d, want %d", tt.b, tt.a, got, -tt.want)
		}
	}
}

// withSignatures reemplaza la base activa durante un test.
func withSignatures(t *testing.T, data string) {
	t.Helper()
	sf, err := parseSignatures([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	prev := activeSignatures
	activeSignatures = sf.Signatures
	t.Cleanup(func() { activeSignatures = prev })
}

const confidenceFixture = `{"format":1,"updated":"2026-12-19","signatures":[
 {"product":"openssh","affected":[{"from":"8.5p1","to":"9.8p1","to_excl":true}],"cves":["CVE-2024-6387"],"note":"regreSSHion","severity":"HIGH","score":8.1,
  "fixed":{"ubuntu":["8.9p1-3ubuntu0.10","9.6p1-3ubuntu13.3"],"debian":["9.2p1-2+deb12u3"]}},
 {"product":"apache","affected":[{"from":"2.4.49","to":"2.4.52"}],"cves":["CVE-2099-0001"],"note":"apache de prueba","severity":"CRITICAL","score":9.8},
 {"product":"php","affected":[{"from":"8.1.0","to":"8.1.29","to_excl":true}],"cves":["CVE-2099-0002"],"note":"php de prueba","score":7.5,
  "fixed":{"ubuntu":["8.1.2-1ubuntu2.18"]}}
]}`

func TestConfianza(t *testing.T) {
	withSignatures(t, confidenceFixture)

	tests := []struct {
		evidence   string
		cve        string
		confidence string
	}{
		// Caso A2 del laboratorio: Ubuntu 22.04 con el parche de regreSSHion.
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "CVE-2024-6387", ConfidenceDiscarded},
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13", "CVE-2024-6387", ConfidenceDiscarded},
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", "CVE-2024-6387", ConfidenceHigh},
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "CVE-2024-6387", ConfidenceDiscarded},
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2", "CVE-2024-6387", ConfidenceHigh},
		// Ubuntu 23.04: hay revisión pero no datos para esa versión.
		{"SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3", "CVE-2024-6387", ConfidenceMedium},
		// Compilación oficial.
		{"SSH-2.0-OpenSSH_9.6p1", "CVE-2024-6387", ConfidenceHigh},
		// Marca de distribución sin revisión.
		{"Apache/2.4.52 (Ubuntu)", "CVE-2099-0001", ConfidenceLow},
		{"Apache/2.4.51 (CentOS) OpenSSL/1.0.2k-fips", "CVE-2099-0001", ConfidenceLow},
		{"Apache/2.4.49 (Unix)", "CVE-2099-0001", ConfidenceHigh},
		// Revisión pegada a la versión (X-Powered-By).
		{"PHP/8.1.2-1ubuntu2.18", "CVE-2099-0002", ConfidenceDiscarded},
		{"PHP/8.1.2-1ubuntu2.14", "CVE-2099-0002", ConfidenceHigh},
	}
	for _, tt := range tests {
		hits := CorrelateCVEs(tt.evidence)
		if len(hits) != 1 || hits[0].CVEIDs[0] != tt.cve {
			t.Errorf("%q: hits = %+v, esperaba %s", tt.evidence, hits, tt.cve)
			continue
		}
		if hits[0].Confidence != tt.confidence {
			t.Errorf("%q: confianza %q, esperaba %q (%s)", tt.evidence, hits[0].Confidence, tt.confidence, hits[0].Reason)
		}
		if tt.confidence != ConfidenceHigh && hits[0].Reason == "" {
			t.Errorf("%q: falta la explicación", tt.evidence)
		}
		if hits[0].Evidence != tt.evidence {
			t.Errorf("%q: evidencia %q", tt.evidence, hits[0].Evidence)
		}
	}
}

func TestVariasEvidenciasYOrden(t *testing.T) {
	withSignatures(t, confidenceFixture)

	// La versión no está en el banner sino en los headers HTTP.
	hits := CorrelateCVEs("HTTP/1.1 200 OK", "", "Apache/2.4.52 (Ubuntu)", "PHP/8.1.2-1ubuntu2.18")
	if len(hits) != 2 {
		t.Fatalf("hits = %+v", hits)
	}
	// Las descartadas van al final aunque tengan más puntaje.
	if hits[0].CVEIDs[0] != "CVE-2099-0001" || hits[1].Confidence != ConfidenceDiscarded {
		t.Errorf("orden = %+v", hits)
	}
	if CorrelateCVEs() != nil || CorrelateCVEs("", " ") != nil {
		t.Error("sin evidencias no debería haber coincidencias")
	}
}

func TestFixedInvalido(t *testing.T) {
	bad := `{"format":1,"updated":"x","signatures":[{"product":"openssh","affected":[{"to":"1.0"}],"cves":["CVE-1"],"fixed":{"arch":["1.0-1"]}}]}`
	if _, err := parseSignatures([]byte(bad)); err == nil {
		t.Error("una distribución desconocida en 'fixed' debería rechazarse")
	}
}

// Caso A1 del laboratorio: Apache 2.4.49 en un puerto no estándar, que no
// habla primero. Con -sV, Falken tiene que sondear HTTP, leer el header
// Server y correlacionar CVE-2021-41773.
func TestSVSondeaHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49 (Unix)")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		w.Write([]byte(`<html><head><meta content="WordPress 6.4.2" name="generator"><title>Inicio</title></head></html>`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	results := make(chan Result, 1)
	scanPortTCP(context.Background(), u.Hostname(), port, 400, true, false, results)
	res := <-results

	if res.Service != "http · Apache/2.4.49 (Unix)" {
		t.Errorf("servicio = %q", res.Service)
	}
	if res.WebInfo == nil || res.WebInfo.PoweredBy != "PHP/8.1.2" || res.WebInfo.Generator != "WordPress 6.4.2" {
		t.Errorf("web = %+v", res.WebInfo)
	}
	if !hasCVE(res.CVEHints, "CVE-2021-41773") {
		t.Errorf("no correlacionó CVE-2021-41773: %+v", res.CVEHints)
	}
	if res.CVEHints[0].Confidence != ConfidenceHigh {
		t.Errorf("confianza = %q", res.CVEHints[0].Confidence)
	}
}

func TestNeedsHTTPProbe(t *testing.T) {
	tests := []struct {
		port   int
		banner string
		want   bool
	}{
		{8081, "", true},
		{80, "HTTP/1.1 200 OK", true},
		{443, "TLS cert: CN=x | Issuer=y | Expira=z", true},
		{22, "SSH-2.0-OpenSSH_9.6p1", false},
		{445, "", false},
		{6379, "", false},
	}
	for _, tt := range tests {
		if got := needsHTTPProbe(tt.port, tt.banner); got != tt.want {
			t.Errorf("needsHTTPProbe(%d, %q) = %v", tt.port, tt.banner, got)
		}
	}
}