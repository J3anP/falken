package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/J3anP/falken/scanner"
)

// Aviso OSV con la misma forma que los de canonical/ubuntu-security-notices.
const ubuntu6387 = `{"id":"UBUNTU-CVE-2024-6387","affected":[
 {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:8.9p1-3ubuntu0.10"}]}]},
 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.3"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:FIPS:22.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:8.9p1-3ubuntu0.fips.1"}]}]},
 {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"openssh-ssh1"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.9-1"}]}]}
]}`

// Extracto del JSON del Debian Security Tracker: paquetes que no
// interesan (se saltan sin decodificar), estados abiertos y "0".
const debianTracker = `{
 "apache2": {"CVE-2021-41773": {"releases": {"bullseye": {"status": "resolved", "fixed_version": "2.4.51-1"}}}},
 "openssh": {
  "CVE-2024-6387": {"releases": {
    "bookworm": {"status": "resolved", "fixed_version": "1:9.2p1-2+deb12u3"},
    "bullseye": {"status": "resolved", "fixed_version": "0"},
    "trixie":   {"status": "open"}}},
  "CVE-2099-9999": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "1:9.2p1-2+deb12u9"}}}
 },
 "php8.2": {"CVE-2099-0002": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "8.2.20-1~deb12u1"}}}}
}`

func distroServers(t *testing.T) (ubuntu, debian *httptest.Server, ubuntuHits *int32) {
	t.Helper()
	var hits int32
	ubuntu = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		switch r.URL.Path {
		case "/2024/UBUNTU-CVE-2024-6387.json":
			if n == 1 { // el primer intento falla: debe reintentar
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			io.WriteString(w, ubuntu6387)
		default:
			http.NotFound(w, r)
		}
	}))
	debian = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, debianTracker)
	}))
	t.Cleanup(ubuntu.Close)
	t.Cleanup(debian.Close)
	return ubuntu, debian, &hits
}

func TestDatosDeParches(t *testing.T) {
	old := cfgRetryUnit
	cfgRetryUnit = time.Millisecond
	defer func() { cfgRetryUnit = old }()

	ubuntu, debian, _ := distroServers(t)
	cfg := config{ubuntuOSV: ubuntu.URL, debianTracker: debian.URL, log: io.Discard}

	sigs := []scanner.Signature{
		{Product: "openssh", CVEs: []string{"CVE-2024-6387"}},
		{Product: "openssh", CVEs: []string{"CVE-2016-6210"}},                  // sin aviso de Ubuntu (404)
		{Product: "openssh", CVEs: []string{"CVE-2016-6210", "CVE-2016-6515"}}, // manual con varios CVEs: no se toca
		{Product: "apache", CVEs: []string{"CVE-2021-41773"}},                  // apache no muestra revisión: no se consulta
		{Product: "php", CVEs: []string{"CVE-2099-0002"}},
	}
	n := applyFixes(sigs, fetchDistroFixes(context.Background(), cfg, sigs))
	if n != 2 {
		t.Errorf("firmas con datos de parche = %d, want 2", n)
	}

	want := map[string][]string{
		"ubuntu": {"8.9p1-3ubuntu0.10", "9.6p1-3ubuntu13.3"}, // sin epoch, sin FIPS ni otros paquetes
		"debian": {"9.2p1-2+deb12u3"},                        // sin "0" ni estados abiertos
	}
	if !reflect.DeepEqual(sigs[0].Fixed, want) {
		t.Errorf("CVE-2024-6387 fixed = %v, want %v", sigs[0].Fixed, want)
	}
	if sigs[1].Fixed != nil || sigs[2].Fixed != nil || sigs[3].Fixed != nil {
		t.Errorf("no debería haber datos: %v %v %v", sigs[1].Fixed, sigs[2].Fixed, sigs[3].Fixed)
	}
	if got := sigs[4].Fixed["debian"]; len(got) != 1 || got[0] != "8.2.20-1~deb12u1" {
		t.Errorf("php8.2 debería contar como php: %v", sigs[4].Fixed)
	}
}

func TestDistroCaidaNoEsFatal(t *testing.T) {
	old := cfgRetryUnit
	cfgRetryUnit = time.Millisecond
	defer func() { cfgRetryUnit = old }()

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer down.Close()

	var log strings.Builder
	cfg := config{ubuntuOSV: down.URL, debianTracker: down.URL, log: &log}
	sigs := []scanner.Signature{{Product: "openssh", CVEs: []string{"CVE-2024-6387"}}}
	if n := applyFixes(sigs, fetchDistroFixes(context.Background(), cfg, sigs)); n != 0 {
		t.Errorf("n = %d", n)
	}
	if !strings.Contains(log.String(), "1 con error") || !strings.Contains(log.String(), "no disponible") {
		t.Errorf("debería avisar de los errores:\n%s", log.String())
	}
}

// El generador completo, con NVD falso + Debian/Ubuntu falsos, produce un
// archivo que Falken usa para descartar el falso positivo de Ubuntu.
func TestGeneradorConParches(t *testing.T) {
	old := cfgRetryUnit
	cfgRetryUnit = time.Millisecond
	defer func() { cfgRetryUnit = old }()

	nvd := httptest.NewServer(&fakeNVD{})
	defer nvd.Close()
	ubuntu, debian, _ := distroServers(t)

	cfg := testConfig(t, nvd.URL)
	cfg.ubuntuOSV, cfg.debianTracker = ubuntu.URL, debian.URL
	if _, err := run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	out := loadOutput(t, cfg.outPath)
	s := find(out, "openssh", "CVE-2024-6387")
	if s == nil || len(s.Fixed["ubuntu"]) != 2 || len(s.Fixed["debian"]) != 1 {
		t.Fatalf("CVE-2024-6387 sin datos de parche: %+v", s)
	}
}