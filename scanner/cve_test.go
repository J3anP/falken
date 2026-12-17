package scanner

import "testing"

func TestCorrelateCVEs(t *testing.T) {
	tests := []struct {
		banner  string
		wantCVE string // "" = no debería haber coincidencia
	}{
		{"220 (vsFTPd 2.3.4)", "CVE-2011-2523"},
		{"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)", "CVE-2021-41773"},
		{"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8", "CVE-2016-6210"},
		{"Server: Microsoft-IIS/6.0", "CVE-2017-7269"},
		{"SSH-2.0-OpenSSH_9.6", ""},
		{"Server: nginx/1.25.3", ""},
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
		found := false
		for _, h := range hits {
			for _, id := range h.CVEIDs {
				if id == tt.wantCVE {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("CorrelateCVEs(%q) = %+v, esperaba %s", tt.banner, hits, tt.wantCVE)
		}
	}
}