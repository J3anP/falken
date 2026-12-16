package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/J3anP/falken/scanner"
)

func main() {
	scanner.PrintBanner()
	cfg := scanner.ParseFlags()

	// Modo diff: compara dos reportes JSON previos y termina, sin escanear nada.
	if cfg.DiffOld != "" && cfg.DiffNew != "" {
		diff, err := scanner.DiffReports(cfg.DiffOld, cfg.DiffNew)
		if err != nil {
			scanner.LogError("%v", err)
			os.Exit(1)
		}
		printDiff(diff)
		return
	}

	ports, err := scanner.ParsePorts(cfg.PortsRaw)
	if err != nil {
		scanner.LogError("%v", err)
		os.Exit(1)
	}

	targets, err := resolveTargets(cfg)
	if err != nil {
		scanner.LogError("%v", err)
		os.Exit(1)
	}

	var scope *scanner.Scope
	if cfg.ScopeFile != "" {
		scope, err = scanner.LoadScope(cfg.ScopeFile)
		if err != nil {
			scanner.LogError("%v", err)
			os.Exit(1)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if cfg.Watch > 0 {
		runWatch(ctx, cfg, targets, ports, scope)
		return
	}

	reports := scanAll(ctx, cfg, targets, ports, scope, true)
	if err := writeOutputs(cfg, reports); err != nil {
		scanner.LogError("%v", err)
		os.Exit(1)
	}
}

// scanAll corre el pipeline completo sobre cada objetivo, saltando los que
// estén fuera de scope. Con verbose=false no imprime los reportes por
// objetivo (lo usa el modo --watch a partir del segundo ciclo).
func scanAll(ctx context.Context, cfg *scanner.Config, targets []string, ports []int, scope *scanner.Scope, verbose bool) []scanner.ScanReport {
	var reports []scanner.ScanReport

	for _, target := range targets {
		if scope != nil && !scope.Allows(target) {
			scanner.LogError("Objetivo fuera de scope, se omite: %s", target)
			continue
		}

		report := runTargetPipeline(ctx, cfg, target, ports, verbose)
		reports = append(reports, report)

		if ctx.Err() != nil {
			break
		}
	}
	return reports
}

// writeOutputs escribe todos los formatos de salida pedidos por flags.
func writeOutputs(cfg *scanner.Config, reports []scanner.ScanReport) error {
	if cfg.OutputPath != "" {
		if err := exportReports(reports, cfg.OutputPath); err != nil {
			return err
		}
		scanner.LogSuccess("Resultados exportados a %s", cfg.OutputPath)
	}

	if cfg.OutputGrep != "" {
		if err := scanner.ExportGrepable(reports, cfg.OutputGrep); err != nil {
			return err
		}
		scanner.LogSuccess("Lista greppable exportada a %s", cfg.OutputGrep)
	}

	if cfg.ReportPath != "" {
		if err := scanner.ExportMarkdown(reports, cfg.ReportPath); err != nil {
			return err
		}
		scanner.LogSuccess("Informe Markdown generado en %s", cfg.ReportPath)
	}
	return nil
}

// minWatchInterval evita re-escanear un objetivo en bucle cerrado por un
// typo en --watch (ej. 10s en vez de 10m).
const minWatchInterval = time.Minute

// runWatch re-escanea todos los objetivos cada cfg.Watch. Guarda un
// snapshot JSON por objetivo y ciclo en cfg.WatchDir (compatibles con
// --diff-old/--diff-new) y solo imprime lo que cambió respecto al ciclo
// anterior. Se detiene con Ctrl+C.
func runWatch(ctx context.Context, cfg *scanner.Config, targets []string, ports []int, scope *scanner.Scope) {
	if cfg.Watch < minWatchInterval {
		scanner.LogError("El intervalo de --watch debe ser de al menos %s (recibido: %s)", minWatchInterval, cfg.Watch)
		os.Exit(1)
	}
	if err := os.MkdirAll(cfg.WatchDir, 0755); err != nil {
		scanner.LogError("No se pudo crear %s: %v", cfg.WatchDir, err)
		os.Exit(1)
	}

	scanner.LogInfo("Modo monitoreo: re-escaneo cada %s, snapshots en %s (Ctrl+C para salir)", cfg.Watch, cfg.WatchDir)

	previous := map[string]scanner.ScanReport{}

	for cycle := 1; ; cycle++ {
		first := cycle == 1
		reports := scanAll(ctx, cfg, targets, ports, scope, first)

		// Un ciclo interrumpido a la mitad no se guarda ni se compara:
		// generaría falsos "puertos cerrados".
		if ctx.Err() != nil {
			fmt.Println()
			scanner.LogInfo("Monitoreo detenido.")
			return
		}

		stamp := time.Now().Format("20060102-150405")
		changed := 0

		for _, r := range reports {
			if !r.HostAlive {
				scanner.LogError("[%s] %s no respondió en este ciclo; se mantiene la referencia anterior", stamp, r.Target)
				continue
			}

			snap := filepath.Join(cfg.WatchDir, fmt.Sprintf("%s_%s.json", safeFileName(r.Target), stamp))
			if err := scanner.ExportJSON(r, snap); err != nil {
				scanner.LogError("No se pudo guardar el snapshot de %s: %v", r.Target, err)
			}

			if old, ok := previous[r.Target]; ok {
				d := scanner.DiffScanReports(old, r)
				if d.HasChanges() {
					changed++
					scanner.LogSuccess("[%s] Cambios detectados en %s", stamp, r.Target)
					printDiff(d)
				}
			}
			previous[r.Target] = r
		}

		if !first && changed == 0 {
			scanner.LogInfo("[%s] Ciclo %d: sin cambios en %d objetivo(s)", stamp, cycle, len(reports))
		}

		// Los formatos de salida (-o, -oG, --report) se sobrescriben con el
		// estado más reciente en cada ciclo.
		if err := writeOutputs(cfg, reports); err != nil {
			scanner.LogError("%v", err)
		}

		select {
		case <-time.After(cfg.Watch):
		case <-ctx.Done():
			fmt.Println()
			scanner.LogInfo("Monitoreo detenido.")
			return
		}
	}
}

// safeFileName convierte un objetivo (IP, dominio) en un nombre de archivo
// válido en Windows y Linux.
func safeFileName(s string) string {
	r := strings.NewReplacer(":", "_", "/", "_", "\\", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	return r.Replace(s)
}

// resolveTargets devuelve la lista final de objetivos a escanear: toma el
// único objetivo de -t o todos los de -tL, y expande cualquier entrada que
// sea un rango CIDR (ej. 10.0.0.0/24) a sus IPs individuales.
func resolveTargets(cfg *scanner.Config) ([]string, error) {
	var raw []string
	if cfg.TargetsFile != "" {
		var err error
		raw, err = scanner.LoadTargetsFile(cfg.TargetsFile)
		if err != nil {
			return nil, err
		}
	} else {
		raw = []string{cfg.Target}
	}

	var targets []string
	for _, t := range raw {
		expanded, err := scanner.ExpandTarget(t)
		if err != nil {
			return nil, err
		}
		targets = append(targets, expanded...)
	}
	return targets, nil
}

// runTargetPipeline corre todo el pipeline (passive recon, WAF, scan,
// reporte por terminal) para un único objetivo.
func runTargetPipeline(ctx context.Context, cfg *scanner.Config, target string, ports []int, verbose bool) scanner.ScanReport {
	targetCfg := *cfg
	targetCfg.Target = target

	if verbose {
		printScanInfo(&targetCfg, ports)
	}

	var passiveReport *scanner.PassiveReport
	if cfg.Passive {
		scanner.LogInfo("Reconocimiento pasivo (crt.sh, DNS, WHOIS, favicon, headers)...")
		pr := scanner.RunPassiveRecon(ctx, target, cfg.Timeout)
		passiveReport = &pr
	}

	var wafResult string
	if cfg.WAFDetect {
		wafResult = scanner.DetectWAF(ctx, target, true, cfg.Timeout)
		if wafResult == "" {
			wafResult = scanner.DetectWAF(ctx, target, false, cfg.Timeout)
		}
	}

	if verbose && !cfg.SkipDiscovery {
		scanner.LogInfo("Verificando host...")
	}

	report := scanner.RunScan(ctx, &targetCfg, ports)
	report.Passive = passiveReport

	if !report.HostAlive {
		if verbose {
			scanner.LogError("Host no responde (usa -Pn para forzar el escaneo): %s", target)
		}
		return report
	}

	if verbose {
		if passiveReport != nil {
			printPassiveReport(*passiveReport)
		}
		printFinalReport(report, len(ports), cfg.WAFDetect, wafResult)
	}

	return report
}

// exportReports escribe un único reporte si solo hubo un objetivo, o un
// arreglo JSON de reportes si se escanearon varios (-tL).
func exportReports(reports []scanner.ScanReport, path string) error {
	if len(reports) == 1 {
		return scanner.ExportJSON(reports[0], path)
	}

	data, err := json.MarshalIndent(reports, "", "  ")
	if err != nil {
		return fmt.Errorf("no se pudo serializar los reportes: %w", err)
	}
	return os.WriteFile(path, data, 0644)
}

func printDiff(d scanner.DiffResult) {
	separator := strings.Repeat("-", 50)

	fmt.Println("\n" + separator)
	fmt.Printf("  DIFF — %s\n", d.Target)
	fmt.Println(separator)

	if len(d.NewPorts) > 0 {
		fmt.Printf("  Puertos nuevos (%d):\n", len(d.NewPorts))
		for _, r := range d.NewPorts {
			if r.Service != "" {
				fmt.Printf("    + %-6d  %s\n", r.Port, r.Service)
			} else {
				fmt.Printf("    + %d\n", r.Port)
			}
		}
	}

	if len(d.ClosedPorts) > 0 {
		fmt.Printf("  Puertos cerrados (%d):\n", len(d.ClosedPorts))
		for _, r := range d.ClosedPorts {
			if r.Service != "" {
				fmt.Printf("    - %-6d  (antes: %s)\n", r.Port, r.Service)
			} else {
				fmt.Printf("    - %d\n", r.Port)
			}
		}
	}

	if len(d.ChangedPorts) > 0 {
		fmt.Printf("  Servicios cambiados (%d):\n", len(d.ChangedPorts))
		for _, c := range d.ChangedPorts {
			fmt.Printf("    ~ %-6d  %s  ->  %s\n", c.Port, c.Before, c.After)
		}
	}

	if len(d.NewPorts) == 0 && len(d.ClosedPorts) == 0 && len(d.ChangedPorts) == 0 {
		fmt.Println("  Sin cambios detectados")
	}

	fmt.Printf("  Sin cambios: %d puerto(s)\n", d.UnchangedPorts)
	fmt.Println(separator)
}

func printScanInfo(cfg *scanner.Config, ports []int) {
	mode := "TCP"
	if cfg.UDP {
		mode = "UDP"
	}

	fmt.Printf("  Objetivo   %s\n", cfg.Target)
	fmt.Printf("  Puertos    %s\n", scanner.DescribePorts(cfg.PortsRaw, len(ports)))
	fmt.Printf("  Workers    %d\n", cfg.Workers)
	fmt.Printf("  Modo       %s\n", mode)
	if cfg.RateLimit > 0 {
		fmt.Printf("  Rate limit %d conexiones/seg\n", cfg.RateLimit)
	}
	fmt.Println()
}

func printPassiveReport(pr scanner.PassiveReport) {
	separator := strings.Repeat("-", 50)

	fmt.Println("\n" + separator)
	fmt.Println("  RECONOCIMIENTO PASIVO")
	fmt.Println(separator)

	if len(pr.Subdomains) > 0 {
		fmt.Printf("  Subdominios (%d, vía crt.sh):\n", len(pr.Subdomains))
		limit := len(pr.Subdomains)
		if limit > 15 {
			limit = 15
		}
		for _, s := range pr.Subdomains[:limit] {
			fmt.Printf("    - %s\n", s)
		}
		if len(pr.Subdomains) > limit {
			fmt.Printf("    ... y %d más\n", len(pr.Subdomains)-limit)
		}
	} else {
		fmt.Println("  Subdominios: ninguno encontrado")
	}

	fmt.Println()
	if len(pr.DNS.IPs) > 0 {
		fmt.Printf("  IPs           %s\n", strings.Join(pr.DNS.IPs, ", "))
	}
	if len(pr.DNS.MX) > 0 {
		fmt.Printf("  MX            %s\n", strings.Join(pr.DNS.MX, ", "))
	}
	if len(pr.DNS.NS) > 0 {
		fmt.Printf("  NS            %s\n", strings.Join(pr.DNS.NS, ", "))
	}
	if pr.DNS.CNAME != "" {
		fmt.Printf("  CNAME         %s\n", pr.DNS.CNAME)
	}
	if len(pr.DNS.TXT) > 0 {
		fmt.Printf("  TXT           %d registro(s)\n", len(pr.DNS.TXT))
	}

	if pr.FaviconHash != "" {
		fmt.Printf("\n  Favicon hash  %s  (buscable en Shodan: http.favicon.hash:%s)\n", pr.FaviconHash, pr.FaviconHash)
	}

	if len(pr.SecurityHeaders) > 0 {
		fmt.Println("\n  Headers de seguridad:")
		for _, h := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"} {
			val, ok := pr.SecurityHeaders[h]
			if !ok {
				continue
			}
			fmt.Printf("    %-28s %s\n", h, val)
		}
	}

	if pr.Whois != "" {
		fmt.Println("\n  WHOIS")
	}

	fmt.Println(separator)
}

func printFinalReport(report scanner.ScanReport, portsScanned int, wafRequested bool, wafResult string) {
	separator := strings.Repeat("-", 50)

	fmt.Println("\n" + separator)
	fmt.Printf("  RESULTADOS — %s\n", report.Target)
	fmt.Println(separator)

	if wafRequested {
		if wafResult != "" {
			fmt.Printf("  WAF/CDN     %s\n", wafResult)
		} else {
			fmt.Println("  WAF/CDN     no detectado")
		}
	}

	fmt.Printf("  Puertos     %d abiertos / %d escaneados\n", len(report.OpenPorts), portsScanned)
	fmt.Printf("  Duración    %s\n", report.Duration)
	if report.Interrupted {
		fmt.Println("  Estado      interrumpido")
	}

	if len(report.OpenPorts) > 0 {
		fmt.Println(separator)
		for _, r := range report.OpenPorts {
			if r.Service != "" {
				fmt.Printf("  %-6d  open   %s\n", r.Port, r.Service)
			} else {
				fmt.Printf("  %-6d  open\n", r.Port)
			}
			for _, hint := range r.CVEHints {
				fmt.Printf("           ⚠ %s — %s\n", strings.Join(hint.CVEIDs, ", "), hint.Note)
			}
			if r.WebInfo != nil {
				line := fmt.Sprintf("           web: %s %d", r.WebInfo.Scheme, r.WebInfo.StatusCode)
				if r.WebInfo.Server != "" {
					line += fmt.Sprintf("  Server: %s", r.WebInfo.Server)
				}
				if r.WebInfo.Title != "" {
					line += fmt.Sprintf("  — %q", r.WebInfo.Title)
				}
				fmt.Println(line)
			}
		}
	}

	fmt.Println(separator)
}