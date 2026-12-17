package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func loadTestScope(t *testing.T, content string) *Scope {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.txt")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := LoadScope(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScopeAllows(t *testing.T) {
	s := loadTestScope(t, `
# alcance autorizado
10.10.0.0/24
192.168.5.20
app.acme.test
*.dev.acme.test
`)

	tests := []struct {
		target string
		want   bool
	}{
		{"10.10.0.1", true},
		{"10.10.0.254", true},
		{"10.10.1.1", false},
		{"192.168.5.20", true},
		{"192.168.5.21", false},
		{"app.acme.test", true},
		{"APP.ACME.TEST", true},
		{"api.dev.acme.test", true},
		{"a.b.dev.acme.test", true},
		// El comodín cubre subdominios, no el dominio raíz.
		{"dev.acme.test", false},
		// Un dominio que solo "termina parecido" no entra.
		{"evildev.acme.test", false},
		{"otro.invalid", false},
	}

	for _, tt := range tests {
		if got := s.Allows(tt.target); got != tt.want {
			t.Errorf("Allows(%q) = %v, want %v", tt.target, got, tt.want)
		}
	}
}

func TestLoadScopeErrors(t *testing.T) {
	dir := t.TempDir()

	bad := filepath.Join(dir, "bad.txt")
	os.WriteFile(bad, []byte("10.0.0.0/99\n"), 0644)
	if _, err := LoadScope(bad); err == nil {
		t.Error("un CIDR inválido debería dar error")
	}

	empty := filepath.Join(dir, "empty.txt")
	os.WriteFile(empty, []byte("# nada\n"), 0644)
	if _, err := LoadScope(empty); err == nil {
		t.Error("un scope vacío debería dar error")
	}
}