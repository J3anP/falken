package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hasCVE(hits []CVEMatch, id string) bool {
	for _, h := range hits {
		for _, c := range h.CVEIDs {
			if c == id {
				return true
			}
		}
	}
	return false
}

// withManualSignatures usa solo las firmas curadas a mano durante un test.
// Los tests del motor de correlación no deben depender de signatures.json:
// ese archivo se regenera desde el NVD y cada semana trae CVEs nuevos, así
// que una versión que hoy no tiene coincidencias mañana puede tenerlas.
func withManualSignatures(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile("signatures_manual.json")
	if err != nil {
		t.Fatal(err)
	}
	withSignatures(t, string(data))
}

func TestCorrelateCVEs(t *testing.T) {
	withManualSignatures(t)

	tests := []struct {
		banner  string
		wantCVE string // "" = no debería haber ninguna coincidencia
	}{
		{"220 (vsFTPd 2.3.4)", "CVE-2011-2523"},
		{"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)", "CVE-2021-41773"},
		{"Server: Apache/2.4.50", "CVE-2021-42013"},
		{"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8", "CVE-2016-6210"},
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "CVE-2024-6387"},
		{"SSH-2.0-OpenSSH_8.5p1", "CVE-2024-6387"},
		{"Server: Microsoft-IIS/6.0", "CVE-2017-7269"},
		{"220 mail.acme.test ESMTP Exim 4.90.1 #2", "CVE-2019-10149"},
		{"220 ProFTPD 1.3.5 Server (Debian)", "CVE-2015-3306"},
		{"Server: nginx/1.3.12", "CVE-2013-2028"},
		{"Server: Apache/2.2.22 (Debian) OpenSSL/1.0.1e", "CVE-2014-0160"},

		// Versiones ya parcheadas que la tabla anterior (texto) marcaba mal:
		{"220 ProFTPD 1.3.5a Server", ""},
		{"Server: Apache/2.2.22 OpenSSL/1.0.1g", ""},
		{"220 ProFTPD 1.3.3c Server", ""},
		// Fuera de rango:
		{"SSH-2.0-OpenSSH_9.8p1", ""},
		{"SSH-2.0-OpenSSH_9.9p1", ""},
		{"220 mail ESMTP Exim 4.92", ""},
		{"Server: nginx/1.25.3", ""},
		{"Server: Apache/2.4.51", ""},
		// Sin versión, o el producto como parte de otra palabra:
		{"Server: Apache", ""},
		{"Server: Apache-Coyote/1.1", ""},
		{"Server: myapache/2.4.49", ""},
		{"", ""},
	}

	for _, tt := range tests {
		hits := CorrelateCVEs(tt.banner)
		if tt.wantCVE == "" {
			if len(hits) != 0 {
				t.Errorf("CorrelateCVEs(%q) = %+v, no esperaba coincidencias", tt.banner, hits)
			}
			continue
		}
		if !hasCVE(hits, tt.wantCVE) {
			t.Errorf("CorrelateCVEs(%q) = %+v, esperaba %s", tt.banner, hits, tt.wantCVE)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"4.7", "4.7.0", 0},
		{"1.0.1", "1.0.1f", -1},
		{"1.0.1f", "1.0.1g", -1},
		{"9.7p1", "9.7p1", 0},
		{"9.6p1", "9.7p1", -1},
		{"4.90.1", "4.91", -1},
		{"1.3.10", "1.3.9", 1},
		{"10.0", "9.9", 1},
	}
	for _, tt := range tests {
		a, ok1 := parseVersion(tt.a)
		b, ok2 := parseVersion(tt.b)
		if !ok1 || !ok2 {
			t.Fatalf("no se pudo parsear %q o %q", tt.a, tt.b)
		}
		if got := compareVersions(a, b); got != tt.want {
			t.Errorf("compare(%s, %s) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestSignaturesIntegradasSonValidas(t *testing.T) {
	sf, err := parseSignatures(embeddedSignatures)
	if err != nil {
		t.Fatalf("scanner/signatures.json es inválido: %v", err)
	}
	if sf.Updated == "" {
		t.Error("signatures.json debería tener la fecha 'updated'")
	}
}

func TestParseSignaturesErrores(t *testing.T) {
	cases := map[string]string{
		"JSON roto":          `{"signatures": [`,
		"sin firmas":         `{"format":1,"signatures":[]}`,
		"sin cves":           `{"signatures":[{"product":"x","affected":[{"from":"1","to":"2"}]}]}`,
		"sin rango":          `{"signatures":[{"product":"x","cves":["CVE-1"]}]}`,
		"versión inválida":   `{"signatures":[{"product":"x","cves":["CVE-1"],"affected":[{"from":"abc","to":"2"}]}]}`,
		"rango invertido":    `{"signatures":[{"product":"x","cves":["CVE-1"],"affected":[{"from":"3","to":"2"}]}]}`,
		"formato del futuro": `{"format":99,"signatures":[{"product":"x","cves":["CVE-1"],"affected":[{"from":"1","to":"2"}]}]}`,
	}
	for name, data := range cases {
		if _, err := parseSignatures([]byte(data)); err == nil {
			t.Errorf("%s: esperaba error", name)
		}
	}
}

// isolateConfigDir hace que UserSignaturesPath apunte a una carpeta
// temporal, para no tocar la configuración real de quien corre los tests.
func isolateConfigDir(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir) // Linux
	t.Setenv("HOME", dir)            // Mac
	t.Setenv("AppData", dir)         // Windows
	t.Cleanup(func() { LoadCVESignatures("") })
}

const testFeed = `{
  "format": 1,
  "updated": "2099-01-01",
  "signatures": [
    {"product": "acmeftpd", "affected": [{"from": "1.0", "to": "1.2"}], "cves": ["CVE-2099-0001"], "note": "prueba"}
  ]
}`

func TestUpdateYLoadCVESignatures(t *testing.T) {
	isolateConfigDir(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(testFeed))
	}))
	defer srv.Close()

	info, err := UpdateCVESignatures(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if info.Count != 1 || info.Updated != "2099-01-01" {
		t.Errorf("info = %+v", info)
	}

	// La base descargada es más nueva que la integrada, así que se usa.
	loaded, err := LoadCVESignatures("")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Source != UserSignaturesPath() {
		t.Errorf("Source = %q, esperaba la base descargada", loaded.Source)
	}
	if !hasCVE(CorrelateCVEs("220 AcmeFTPd 1.1 ready"), "CVE-2099-0001") {
		t.Error("la firma descargada debería estar activa")
	}
}

func TestBaseDescargadaViejaNoReemplazaALaIntegrada(t *testing.T) {
	isolateConfigDir(t)
	old := strings.Replace(testFeed, "2099-01-01", "2000-01-01", 1)
	os.MkdirAll(filepath.Dir(UserSignaturesPath()), 0755)
	os.WriteFile(UserSignaturesPath(), []byte(old), 0644)

	info, err := LoadCVESignatures("")
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "integradas en el binario" {
		t.Errorf("Source = %q; una descarga más vieja no debería ganarle a la integrada", info.Source)
	}
	if !hasCVE(CorrelateCVEs("220 (vsFTPd 2.3.4)"), "CVE-2011-2523") {
		t.Error("las firmas integradas deberían seguir activas")
	}
}

func TestBaseDescargadaDañadaUsaLaIntegrada(t *testing.T) {
	isolateConfigDir(t)
	os.MkdirAll(filepath.Dir(UserSignaturesPath()), 0755)
	os.WriteFile(UserSignaturesPath(), []byte("{roto"), 0644)

	info, err := LoadCVESignatures("")
	if err != nil {
		t.Fatal(err)
	}
	if info.Warning == "" || info.Source != "integradas en el binario" {
		t.Errorf("info = %+v; esperaba aviso y uso de las integradas", info)
	}
}

func TestUpdateFallidoNoBorraLaCopiaAnterior(t *testing.T) {
	isolateConfigDir(t)
	os.MkdirAll(filepath.Dir(UserSignaturesPath()), 0755)
	os.WriteFile(UserSignaturesPath(), []byte(testFeed), 0644)

	for name, handler := range map[string]http.HandlerFunc{
		"404":        func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) },
		"JSON roto":  func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>no es json</html>")) },
		"sin firmas": func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"signatures":[]}`)) },
	} {
		srv := httptest.NewServer(handler)
		if _, err := UpdateCVESignatures(context.Background(), srv.URL); err == nil {
			t.Errorf("%s: esperaba error", name)
		}
		srv.Close()

		data, _ := os.ReadFile(UserSignaturesPath())
		if string(data) != testFeed {
			t.Fatalf("%s: la copia anterior se modificó tras una descarga fallida", name)
		}
	}
}

func TestCVEFilePropio(t *testing.T) {
	isolateConfigDir(t)
	extra := filepath.Join(t.TempDir(), "mias.json")
	os.WriteFile(extra, []byte(testFeed), 0644)

	info, err := LoadCVESignatures(extra)
	if err != nil {
		t.Fatal(err)
	}
	if info.Extra != 1 || info.Count < 2 {
		t.Errorf("info = %+v", info)
	}
	// Activas las propias y las oficiales a la vez.
	if !hasCVE(CorrelateCVEs("AcmeFTPd 1.0"), "CVE-2099-0001") || !hasCVE(CorrelateCVEs("vsFTPd 2.3.4"), "CVE-2011-2523") {
		t.Error("deberían estar activas las firmas propias y las oficiales")
	}

	if _, err := LoadCVESignatures(filepath.Join(t.TempDir(), "no-existe.json")); err == nil {
		t.Error("un --cve-file inexistente debería dar error")
	}
}