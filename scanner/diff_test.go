package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDiffScanReports(t *testing.T) {
	old := ScanReport{Target: "10.0.0.1", HostAlive: true, OpenPorts: []Result{
		{Port: 21, State: "open", Service: "vsftpd 2.3.4"},
		{Port: 22, State: "open", Service: "OpenSSH_8.9"},
		{Port: 80, State: "open", Service: "nginx/1.18.0"},
	}}
	cur := ScanReport{Target: "10.0.0.1", HostAlive: true, OpenPorts: []Result{
		{Port: 22, State: "open", Service: "OpenSSH_8.9"},
		{Port: 80, State: "open", Service: "nginx/1.25.3"},
		{Port: 8443, State: "open"},
		{Port: 443, State: "open"},
	}}

	d := DiffScanReports(old, cur)

	if !d.HasChanges() {
		t.Fatal("HasChanges debería ser true")
	}
	if len(d.NewPorts) != 2 || d.NewPorts[0].Port != 443 || d.NewPorts[1].Port != 8443 {
		t.Errorf("NewPorts = %+v, want [443 8443] ordenados", d.NewPorts)
	}
	if len(d.ClosedPorts) != 1 || d.ClosedPorts[0].Port != 21 {
		t.Errorf("ClosedPorts = %+v, want [21]", d.ClosedPorts)
	}
	if len(d.ChangedPorts) != 1 || d.ChangedPorts[0].Port != 80 ||
		d.ChangedPorts[0].Before != "nginx/1.18.0" || d.ChangedPorts[0].After != "nginx/1.25.3" {
		t.Errorf("ChangedPorts = %+v", d.ChangedPorts)
	}
	if d.UnchangedPorts != 1 {
		t.Errorf("UnchangedPorts = %d, want 1", d.UnchangedPorts)
	}
}

func TestDiffSinCambios(t *testing.T) {
	r := ScanReport{Target: "x", OpenPorts: []Result{{Port: 22, Service: "ssh"}}}
	if DiffScanReports(r, r).HasChanges() {
		t.Error("dos reportes iguales no deberían tener cambios")
	}
}

func TestDiffReportsDesdeArchivos(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, r ScanReport) string {
		p := filepath.Join(dir, name)
		data, _ := json.Marshal(r)
		os.WriteFile(p, data, 0644)
		return p
	}

	oldPath := write("old.json", ScanReport{Target: "h", OpenPorts: []Result{{Port: 80}}})
	newPath := write("new.json", ScanReport{Target: "h", OpenPorts: []Result{{Port: 80}, {Port: 443}}})

	d, err := DiffReports(oldPath, newPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.NewPorts) != 1 || d.NewPorts[0].Port != 443 {
		t.Errorf("NewPorts = %+v", d.NewPorts)
	}

	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte("no es json"), 0644)
	if _, err := DiffReports(bad, newPath); err == nil {
		t.Error("un JSON inválido debería dar error")
	}
}