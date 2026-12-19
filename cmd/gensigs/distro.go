package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/J3anP/falken/scanner"
)

// Datos de parches de Debian y Ubuntu.
//
// Las distribuciones corrigen los CVEs sin cambiar la versión original del
// software (OpenSSH 8.9p1 de Ubuntu 22.04 sigue diciendo 8.9p1 con todos
// los parches). Lo que sí cambia es la revisión del paquete, y algunos
// servicios la muestran: "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10" o
// "PHP/8.1.2-1ubuntu2.14". Con la revisión que corrige cada CVE, Falken
// puede descartar los falsos positivos de esos servicios.
//
// Fuentes:
//   - Ubuntu: los avisos en formato OSV que Canonical publica en GitHub
//     (un archivo por CVE).
//   - Debian: el JSON completo del Debian Security Tracker.

const (
	defaultUbuntuOSV     = "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/osv/cve"
	defaultDebianTracker = "https://security-tracker.debian.org/tracker/data/json"
)

// distroPackages relaciona un producto de las firmas con los nombres de
// su paquete fuente en Debian/Ubuntu. Solo tiene sentido para productos
// cuyo banner muestra la revisión del paquete.
var distroPackages = map[string]*regexp.Regexp{
	"openssh": regexp.MustCompile(`^openssh$`),
	"php":     regexp.MustCompile(`^php\d+(\.\d+)?$`), // php8.1, php7.4...
}

// fixedData: producto -> CVE -> distribución -> versiones corregidas.
type fixedData map[string]map[string]map[string][]string

func (f fixedData) add(product, cve, distro, version string) {
	version = stripEpoch(strings.TrimSpace(version))
	// "0" = la versión nunca estuvo afectada; las variantes FIPS no
	// aparecen en servidores comunes y solo meterían ruido.
	if version == "" || version == "0" || !strings.Contains(version, "-") || strings.Contains(version, "fips") {
		return
	}
	if f[product] == nil {
		f[product] = map[string]map[string][]string{}
	}
	if f[product][cve] == nil {
		f[product][cve] = map[string][]string{}
	}
	for _, v := range f[product][cve][distro] {
		if v == version {
			return
		}
	}
	f[product][cve][distro] = append(f[product][cve][distro], version)
}

func stripEpoch(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		return v[i+1:]
	}
	return v
}

func productForPackage(pkg string) string {
	for product, re := range distroPackages {
		if re.MatchString(pkg) {
			return product
		}
	}
	return ""
}

// fetchDistroFixes descarga las versiones corregidas de Ubuntu y Debian
// para los CVEs de las firmas. Los errores no son fatales: sin estos datos
// Falken sigue funcionando, solo que esas coincidencias quedan con
// confianza media en vez de poder descartarse.
func fetchDistroFixes(ctx context.Context, cfg config, sigs []scanner.Signature) fixedData {
	data := fixedData{}

	wanted := map[string]string{} // CVE -> producto
	for _, s := range sigs {
		if distroPackages[s.Product] == nil {
			continue
		}
		for _, id := range s.CVEs {
			wanted[id] = s.Product
		}
	}
	if len(wanted) == 0 {
		return data
	}

	if cfg.ubuntuOSV != "" {
		n, failed := fetchUbuntu(ctx, cfg, wanted, data)
		fmt.Fprintf(cfg.log, "  Ubuntu (OSV)                                  %4d CVEs consultados, %4d con parche", len(wanted), n)
		if failed > 0 {
			fmt.Fprintf(cfg.log, ", %d con error", failed)
		}
		fmt.Fprintln(cfg.log)
	}
	if cfg.debianTracker != "" {
		n, err := fetchDebian(ctx, cfg, wanted, data)
		if err != nil {
			fmt.Fprintf(cfg.log, "  Debian Security Tracker: no disponible (%v); se continúa sin esos datos\n", err)
		} else {
			fmt.Fprintf(cfg.log, "  Debian Security Tracker                       %4d CVEs consultados, %4d con parche\n", len(wanted), n)
		}
	}
	return data
}

// --- Ubuntu ------------------------------------------------------------------

type osvRecord struct {
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func fetchUbuntu(ctx context.Context, cfg config, wanted map[string]string, data fixedData) (withFix, failed int) {
	client := &http.Client{Timeout: 30 * time.Second}
	ids := make([]string, 0, len(wanted))
	for id := range wanted {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	jobs := make(chan string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				rec, found, err := fetchUbuntuCVE(ctx, client, cfg.ubuntuOSV, id)
				mu.Lock()
				switch {
				case err != nil:
					failed++
				case found:
					before := len(data[wanted[id]][id][scanner.DistroUbuntu])
					for _, a := range rec.Affected {
						if !strings.HasPrefix(a.Package.Ecosystem, "Ubuntu:") || productForPackage(a.Package.Name) != wanted[id] {
							continue
						}
						for _, r := range a.Ranges {
							for _, ev := range r.Events {
								data.add(wanted[id], id, scanner.DistroUbuntu, ev["fixed"])
							}
						}
					}
					if len(data[wanted[id]][id][scanner.DistroUbuntu]) > before {
						withFix++
					}
				}
				mu.Unlock()
			}
		}()
	}
	for _, id := range ids {
		select {
		case jobs <- id:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	return withFix, failed
}

func fetchUbuntuCVE(ctx context.Context, client *http.Client, base, id string) (osvRecord, bool, error) {
	var rec osvRecord
	parts := strings.Split(id, "-")
	if len(parts) != 3 {
		return rec, false, nil
	}
	u := fmt.Sprintf("%s/%s/UBUNTU-%s.json", strings.TrimRight(base, "/"), parts[1], id)

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return rec, false, err
		}
		req.Header.Set("User-Agent", "falken-gensigs")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
		} else {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
			resp.Body.Close()
			switch {
			case resp.StatusCode == http.StatusNotFound:
				return rec, false, nil // Ubuntu no tiene aviso para ese CVE
			case resp.StatusCode != http.StatusOK:
				lastErr = fmt.Errorf("%s", resp.Status)
			case rerr != nil:
				lastErr = rerr
			default:
				if err := json.Unmarshal(body, &rec); err != nil {
					return rec, false, err
				}
				return rec, true, nil
			}
		}
		if sleep(ctx, time.Duration(attempt+1)*cfgRetryUnit) != nil {
			break
		}
	}
	return rec, false, lastErr
}

// cfgRetryUnit es la espera base entre reintentos a GitHub; los tests la
// bajan a cero.
var cfgRetryUnit = 2 * time.Second

// --- Debian ------------------------------------------------------------------

type debianCVE struct {
	Releases map[string]struct {
		Status       string `json:"status"`
		FixedVersion string `json:"fixed_version"`
	} `json:"releases"`
}

// fetchDebian lee el JSON del tracker (decenas de MB) de forma secuencial y
// solo decodifica los paquetes que interesan.
func fetchDebian(ctx context.Context, cfg config, wanted map[string]string, data fixedData) (int, error) {
	client := &http.Client{Timeout: 5 * time.Minute}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.debianTracker, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "falken-gensigs")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("respondió %s", resp.Status)
	}

	dec := json.NewDecoder(io.LimitReader(resp.Body, 500<<20))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, fmt.Errorf("formato inesperado")
	}

	withFix := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return 0, err
		}
		pkg, _ := tok.(string)
		product := productForPackage(pkg)
		if product == "" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return 0, err
			}
			continue
		}

		var cves map[string]debianCVE
		if err := dec.Decode(&cves); err != nil {
			return 0, err
		}
		for id, c := range cves {
			if wanted[id] != product {
				continue
			}
			for _, rel := range c.Releases {
				if rel.Status == "resolved" {
					before := len(data[product][id][scanner.DistroDebian])
					data.add(product, id, scanner.DistroDebian, rel.FixedVersion)
					if len(data[product][id][scanner.DistroDebian]) > before {
						withFix[id] = true
					}
				}
			}
		}
	}
	return len(withFix), nil
}

// applyFixes copia las versiones corregidas a las firmas de un solo CVE
// (las manuales con varios CVEs no se tocan: no se sabría a cuál aplica).
// Las listas quedan ordenadas para que el archivo sea estable.
func applyFixes(sigs []scanner.Signature, data fixedData) int {
	n := 0
	for i := range sigs {
		s := &sigs[i]
		if len(s.CVEs) != 1 || s.Fixed != nil {
			continue
		}
		byDistro := data[s.Product][s.CVEs[0]]
		if len(byDistro) == 0 {
			continue
		}
		s.Fixed = map[string][]string{}
		for d, list := range byDistro {
			l := append([]string(nil), list...)
			sort.Slice(l, func(a, b int) bool { return scanner.CompareDebVersions(l[a], l[b]) < 0 })
			s.Fixed[d] = l
		}
		n++
	}
	return n
}