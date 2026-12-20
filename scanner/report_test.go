package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMdCell(t *testing.T) {
	tests := map[string]string{
		"":                 "—",
		"  nginx  ":        "nginx",
		"a|b":              `a\|b`,
		"220 FTP\r\nready": "220 FTP  ready",
	}
	for in, want := range tests {
		if got := mdCell(in); got != want {
			t.Errorf("mdCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExportMarkdown(t *testing.T) {
	withManualSignatures(t)

	reports := []ScanReport{
		{
			Target: "10.0.0.5", HostAlive: true, StartTime: time.Now(), Duration: "1s",
			OpenPorts: []Result{
				{Port: 80, State: "open", WebInfo: &WebInfo{Scheme: "http", StatusCode: 200, Title: "Login"}},
				{Port: 21, State: "open", Service: "220 (vsFTPd 2.3.4)", CVEHints: CorrelateCVEs("220 (vsFTPd 2.3.4)")},
			},
		},
		{Target: "10.0.0.6", HostAlive: false},
	}

	path := filepath.Join(t.TempDir(), "informe.md")
	if err := ExportMarkdown(reports, path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	md := string(data)

	for _, want := range []string{
		"Objetivos escaneados: **2** (1 respondieron)",
		"Coincidencias con CVEs conocidos: **1**",
		"| 10.0.0.5 | activo | 2 | 1 |",
		"## 10.0.0.5",
		"CVE-2011-2523",
		`http 200 · "Login"`,
		"Sin respuesta al descubrimiento (1): 10.0.0.6",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("el informe no contiene %q", want)
		}
	}

	// Los puertos se listan ordenados aunque lleguen desordenados.
	if strings.Index(md, "| 21 |") > strings.Index(md, "| 80 |") {
		t.Error("los puertos deberían aparecer ordenados (21 antes que 80)")
	}
	// Un host muerto no tiene sección propia.
	if strings.Contains(md, "## 10.0.0.6") {
		t.Error("un host sin respuesta no debería tener sección de detalle")
	}
}

func TestExportGrepable(t *testing.T) {
	reports := []ScanReport{
		{Target: "a.test", OpenPorts: []Result{{Port: 22, Service: "SSH-2.0-OpenSSH_9.6"}, {Port: 80}}},
		{Target: "b.test"},
	}
	path := filepath.Join(t.TempDir(), "hosts.txt")
	if err := ExportGrepable(reports, path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	want := "a.test:22\tSSH-2.0-OpenSSH_9.6\na.test:80\n"
	if string(data) != want {
		t.Errorf("got %q, want %q", string(data), want)
	}
}