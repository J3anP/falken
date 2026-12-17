package scanner

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestExpandTarget(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []string
		wantLen int
		wantErr bool
	}{
		{name: "dominio pasa tal cual", input: "scanme.nmap.org", want: []string{"scanme.nmap.org"}},
		{name: "IP suelta pasa tal cual", input: "10.0.0.5", want: []string{"10.0.0.5"}},
		{name: "/30 excluye network y broadcast", input: "192.168.1.0/30", want: []string{"192.168.1.1", "192.168.1.2"}},
		{name: "/32 es un solo host", input: "192.168.1.7/32", want: []string{"192.168.1.7"}},
		{name: "/31 conserva ambas IPs", input: "192.168.1.0/31", want: []string{"192.168.1.0", "192.168.1.1"}},
		{name: "IP no alineada usa la red", input: "192.168.1.77/30", want: []string{"192.168.1.77", "192.168.1.78"}},
		{name: "/24 da 254 hosts", input: "10.0.0.0/24", wantLen: 254},
		{name: "/16 está en el límite permitido", input: "10.0.0.0/16", wantLen: 65534},
		{name: "/15 supera el límite", input: "10.0.0.0/15", wantErr: true},
		{name: "CIDR inválido", input: "10.0.0.0/33", wantErr: true},
		{name: "IPv6 no soportado", input: "2001:db8::/120", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExpandTarget(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if tt.want != nil && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
			if tt.wantLen > 0 && len(got) != tt.wantLen {
				t.Errorf("len = %d, want %d", len(got), tt.wantLen)
			}
		})
	}
}

func TestLoadTargetsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	content := "# comentario\n\n  10.0.0.1  \nejemplo.com\n10.0.0.0/30\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := LoadTargetsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.1", "ejemplo.com", "10.0.0.0/30"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	empty := filepath.Join(t.TempDir(), "vacio.txt")
	os.WriteFile(empty, []byte("# solo comentarios\n"), 0644)
	if _, err := LoadTargetsFile(empty); err == nil {
		t.Error("un archivo sin entradas debería dar error")
	}
}