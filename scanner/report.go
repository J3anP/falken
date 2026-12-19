package scanner

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// ExportMarkdown genera un informe en Markdown a partir de uno o más
// ScanReport, listo para pegar en un informe de pentest o convertir a
// PDF/HTML (pandoc, Typora, VS Code, etc.). Agrupa por objetivo y destaca
// primero lo accionable: posibles CVEs y servicios web expuestos.
func ExportMarkdown(reports []ScanReport, path string) error {
	var b strings.Builder

	b.WriteString("# Informe de reconocimiento — Falken\n\n")
	b.WriteString(fmt.Sprintf("Generado: %s\n\n", time.Now().Format("2006-01-02 15:04 MST")))

	// Resumen ejecutivo
	totalOpen, totalCVE, totalKEV, alive := 0, 0, 0, 0
	for _, r := range reports {
		if r.HostAlive {
			alive++
		}
		totalOpen += len(r.OpenPorts)
		for _, p := range r.OpenPorts {
			totalCVE += len(p.CVEHints)
			for _, h := range p.CVEHints {
				if h.KEV {
					totalKEV++
				}
			}
		}
	}

	b.WriteString("## Resumen\n\n")
	b.WriteString(fmt.Sprintf("- Objetivos escaneados: **%d** (%d respondieron)\n", len(reports), alive))
	b.WriteString(fmt.Sprintf("- Puertos abiertos en total: **%d**\n", totalOpen))
	b.WriteString(fmt.Sprintf("- Coincidencias con CVEs conocidos: **%d**\n", totalCVE))
	if totalKEV > 0 {
		b.WriteString(fmt.Sprintf("- De ellas, explotadas activamente según el catálogo KEV de CISA: **%d**\n", totalKEV))
	}
	b.WriteString("\n")

	var down []string
	if alive > 0 {
		b.WriteString("| Objetivo | Estado | Puertos abiertos | Posibles CVEs |\n")
		b.WriteString("|---|---|---|---|\n")
	}
	for _, r := range reports {
		if !r.HostAlive {
			down = append(down, r.Target)
			continue
		}
		state := "activo"
		if r.Interrupted {
			state = "interrumpido"
		}
		cves := 0
		for _, p := range r.OpenPorts {
			cves += len(p.CVEHints)
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %d | %d |\n", mdCell(r.Target), state, len(r.OpenPorts), cves))
	}
	b.WriteString("\n")

	if len(down) > 0 {
		b.WriteString(fmt.Sprintf("Sin respuesta al descubrimiento (%d): ", len(down)))
		if len(down) <= 20 {
			b.WriteString(strings.Join(down, ", "))
		} else {
			b.WriteString(strings.Join(down[:20], ", ") + fmt.Sprintf(" … y %d más", len(down)-20))
		}
		b.WriteString(". Reintentar con `-Pn` si se sabe que están activos.\n\n")
	}

	// Detalle por objetivo (solo los que respondieron)
	for _, r := range reports {
		if !r.HostAlive {
			continue
		}
		b.WriteString(fmt.Sprintf("## %s\n\n", r.Target))

		b.WriteString(fmt.Sprintf("Inicio: %s · Duración: %s\n\n", r.StartTime.Format("2006-01-02 15:04:05"), r.Duration))

		if len(r.OpenPorts) == 0 {
			b.WriteString("No se encontraron puertos abiertos en el rango escaneado.\n\n")
		} else {
			ports := append([]Result(nil), r.OpenPorts...)
			sort.Slice(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })

			b.WriteString("### Puertos abiertos\n\n")
			b.WriteString("| Puerto | Servicio / banner | Web |\n")
			b.WriteString("|---|---|---|\n")
			for _, p := range ports {
				b.WriteString(fmt.Sprintf("| %d | %s | %s |\n", p.Port, mdCell(p.Service), mdCell(webSummary(p.WebInfo))))
			}
			b.WriteString("\n")

			var findings []string
			for _, p := range ports {
				for _, h := range p.CVEHints {
					tag := ""
					if h.Severity != "" {
						tag = fmt.Sprintf(" (%s %.1f)", h.Severity, h.Score)
					}
					if h.KEV {
						tag += " **[explotada activamente — CISA KEV]**"
					}
					findings = append(findings, fmt.Sprintf("- **Puerto %d** — %s%s: %s", p.Port, strings.Join(h.CVEIDs, ", "), tag, h.Note))
				}
			}
			if len(findings) > 0 {
				b.WriteString("### Posibles vulnerabilidades (por versión)\n\n")
				b.WriteString(strings.Join(findings, "\n"))
				b.WriteString("\n\n> Coincidencia por cadena de versión del banner; requiere validación manual antes de reportarse como hallazgo.\n\n")
			}
		}

		if r.Passive != nil {
			writePassiveSection(&b, r.Passive)
		}
	}

	return os.WriteFile(path, []byte(b.String()), 0644)
}

func writePassiveSection(b *strings.Builder, pr *PassiveReport) {
	b.WriteString("### Reconocimiento pasivo\n\n")

	if len(pr.Subdomains) > 0 {
		b.WriteString(fmt.Sprintf("**Subdominios (%d, vía crt.sh):**\n\n", len(pr.Subdomains)))
		for _, s := range pr.Subdomains {
			b.WriteString(fmt.Sprintf("- %s\n", s))
		}
		b.WriteString("\n")
	}

	var dns []string
	if len(pr.DNS.IPs) > 0 {
		dns = append(dns, fmt.Sprintf("- IPs: %s", strings.Join(pr.DNS.IPs, ", ")))
	}
	if len(pr.DNS.MX) > 0 {
		dns = append(dns, fmt.Sprintf("- MX: %s", strings.Join(pr.DNS.MX, ", ")))
	}
	if len(pr.DNS.NS) > 0 {
		dns = append(dns, fmt.Sprintf("- NS: %s", strings.Join(pr.DNS.NS, ", ")))
	}
	if pr.DNS.CNAME != "" {
		dns = append(dns, fmt.Sprintf("- CNAME: %s", pr.DNS.CNAME))
	}
	if len(dns) > 0 {
		b.WriteString("**DNS:**\n\n")
		b.WriteString(strings.Join(dns, "\n"))
		b.WriteString("\n\n")
	}

	if pr.FaviconHash != "" {
		b.WriteString(fmt.Sprintf("**Favicon hash:** `%s` (Shodan: `http.favicon.hash:%s`)\n\n", pr.FaviconHash, pr.FaviconHash))
	}

	if len(pr.SecurityHeaders) > 0 {
		b.WriteString("**Headers de seguridad:**\n\n")
		b.WriteString("| Header | Valor |\n|---|---|\n")
		for _, h := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"} {
			if val, ok := pr.SecurityHeaders[h]; ok {
				b.WriteString(fmt.Sprintf("| %s | %s |\n", h, mdCell(val)))
			}
		}
		b.WriteString("\n")
	}
}

func webSummary(w *WebInfo) string {
	if w == nil {
		return ""
	}
	s := fmt.Sprintf("%s %d", w.Scheme, w.StatusCode)
	if w.Server != "" {
		s += " · " + w.Server
	}
	if w.Title != "" {
		s += " · \"" + w.Title + "\""
	}
	return s
}

// mdCell limpia un valor para que no rompa una tabla Markdown.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.TrimSpace(s)
	if s == "" {
		return "—"
	}
	return s
}