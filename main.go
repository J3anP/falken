package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/J3anP/falken/scanner"
)

func main() {
	scanner.PrintBanner()
	cfg := scanner.ParseFlags()

	// Actualizar firmas de CVE y salir.
	if cfg.UpdateCVEs {
		scanner.LogInfo("Descargando firmas de CVE desde %s ...", cfg.CVESource)
		info, err := scanner.UpdateCVESignatures(context.Background(), cfg.CVESource)
		if err != nil {
			scanner.LogError("No se pudieron actualizar las firmas: %v", err)
			os.Exit(1)
		}
		scanner.LogSuccess("Firmas actualizadas: %d firmas (base del %s) guardadas en %s", info.Count, info.Updated, info.Source)
		return
	}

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

	cveInfo, err = scanner.LoadCVESignatures(cfg.CVEFile)
	if err != nil {
		scanner.LogError("Firmas de CVE: %v", err)
		os.Exit(1)
	}
	if cveInfo.Warning != "" {
		scanner.LogError("%s", cveInfo.Warning)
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

// cveInfo describe la base de firmas de CVE cargada, para mostrarla en el
// encabezado del escaneo.
var cveInfo scanner.CVEDBInfo

// printCVEInfo muestra qué firmas se usan cuando -sV está activo, y sugiere
// actualizarlas si son viejas.
func printCVEInfo(cfg *scanner.Config) {
	if !cfg.GrabBanners {
		return
	}
	line := fmt.Sprintf("  Firmas CVE %d (base del %s)", cveInfo.Count, cveInfo.Updated)
	if cveInfo.Extra > 0 {
		line += fmt.Sprintf(", %d propias", cveInfo.Extra)
	}
	fmt.Println(line)
	if cveInfo.Stale() {
		fmt.Printf("             tienen %d días: corre ./falken --update-cves\n", cveInfo.AgeDays())
	}
}

// maxHintsTerminal limita cuántos CVEs se muestran por puerto en la
// terminal; el detalle completo va en --report y -o.
const maxHintsTerminal = 3

// printCVEHints muestra los CVEs más relevantes de un puerto en el orden
// de CorrelateCVEs (confianza, KEV, puntaje). Los descartados por parche
// de la distribución se resumen en una línea.
func printCVEHints(hints []scanner.CVEMatch) {
	var active, discarded []scanner.CVEMatch
	for _, h := range hints {
		if h.Discarded() {
			discarded = append(discarded, h)
		} else {
			active = append(active, h)
		}
	}

	notes := map[string]bool{}
	var noteOrder []string
	for i, h := range active {
		if i == maxHintsTerminal {
			fmt.Printf("           … y %d CVE(s) más (detalle completo con --report o -o)\n", len(active)-maxHintsTerminal)
			break
		}
		tag := ""
		if h.Severity != "" {
			tag = fmt.Sprintf(" [%s %.1f]", h.Severity, h.Score)
		}
		if h.KEV {
			tag += " [KEV: explotada activamente]"
		}
		if h.Confidence != "" {
			tag += " (confianza " + h.Confidence + ")"
		}
		note := h.Note
		if r := []rune(note); len(r) > 100 {
			note = string(r[:97]) + "..."
		}
		fmt.Printf("           ⚠ %s%s — %s\n", strings.Join(h.CVEIDs, ", "), tag, note)
		if h.Reason != "" && !notes[h.Reason] {
			notes[h.Reason] = true
			noteOrder = append(noteOrder, h.Reason)
		}
	}
	for _, n := range noteOrder {
		fmt.Printf("             ↳ %s\n", n)
	}
	if len(discarded) > 0 {
		fmt.Printf("           ✓ %d CVE(s) descartado(s): %s\n", len(discarded), discardSummary(discarded))
	}
}

// discardSummary resume por qué se descartaron: "parcheados por Ubuntu".
func discardSummary(d []scanner.CVEMatch) string {
	distros := map[string]bool{}
	var names []string
	for _, h := range d {
		for _, n := range []string{"Ubuntu", "Debian"} {
			if strings.Contains(h.Reason, n) && !distros[n] {
				distros[n] = true
				names = append(names, n)
			}
		}
	}
	if len(names) == 0 {
		return "parcheados por la distribución"
	}
	return "parcheados por " + strings.Join(names, " y ") + " (detalle con --report o -o)"
}

// targetOutcome es lo que produce el pipeline de un objetivo: el reporte y
// el WAF detectado (que no forma parte del JSON).
type targetOutcome struct {
	report scanner.ScanReport
	waf    string
	done   bool
}

// scanAll corre el pipeline completo sobre cada objetivo, saltando los que
// estén fuera de scope. Con un solo objetivo (o -hw 1) escanea en serie con
// la salida detallada de siempre; con varios, escanea -hw hosts a la vez y
// muestra un progreso global más los resultados de los hosts activos.
// Con verbose=false no imprime resultados (modo --watch tras el 1er ciclo).
func scanAll(ctx context.Context, cfg *scanner.Config, targets []string, ports []int, scope *scanner.Scope, verbose bool) []scanner.ScanReport {
	var inScope []string
	for _, target := range targets {
		if scope != nil && !scope.Allows(target) {
			scanner.LogError("Objetivo fuera de scope, se omite: %s", target)
			continue
		}
		inScope = append(inScope, target)
	}
	if len(inScope) == 0 {
		return nil
	}

	stopRate := cfg.EnableSharedRateLimit()
	defer stopRate()

	if len(inScope) == 1 || cfg.HostWorkers <= 1 {
		return scanSequential(ctx, cfg, inScope, ports, verbose)
	}
	return scanParallel(ctx, cfg, inScope, ports, verbose)
}

func scanSequential(ctx context.Context, cfg *scanner.Config, targets []string, ports []int, verbose bool) []scanner.ScanReport {
	var reports []scanner.ScanReport

	for _, target := range targets {
		if verbose {
			targetCfg := *cfg
			targetCfg.Target = target
			printScanInfo(&targetCfg, ports)
			if cfg.Passive {
				scanner.LogInfo("Reconocimiento pasivo (crt.sh, DNS, WHOIS, favicon, headers)...")
			}
			if !cfg.SkipDiscovery {
				scanner.LogInfo("Verificando host...")
			}
		}

		o := runTarget(ctx, cfg, target, ports)
		reports = append(reports, o.report)

		if verbose {
			if o.report.HostAlive {
				printTargetResult(o, len(ports), cfg.WAFDetect)
			} else {
				scanner.LogError("Host no responde (usa -Pn para forzar el escaneo): %s", target)
			}
		}

		if ctx.Err() != nil {
			break
		}
	}
	return reports
}

func scanParallel(ctx context.Context, cfg *scanner.Config, targets []string, ports []int, verbose bool) []scanner.ScanReport {
	hostCfg := *cfg
	hostCfg.Quiet = true

	total := len(targets)
	if verbose {
		printMultiScanInfo(cfg, total, ports)
	}

	outcomes := make([]targetOutcome, total)
	sem := make(chan struct{}, cfg.HostWorkers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	finished, alive := 0, 0

	progress := func() {
		fmt.Printf("\r\033[K[hosts] %d/%d completados  %d activos", finished, total, alive)
	}

dispatch:
	for i, target := range targets {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break dispatch
		}

		wg.Add(1)
		go func(i int, target string) {
			defer wg.Done()
			defer func() { <-sem }()

			o := runTarget(ctx, &hostCfg, target, ports)
			o.done = true

			mu.Lock()
			defer mu.Unlock()
			outcomes[i] = o
			finished++
			if o.report.HostAlive {
				alive++
				if verbose {
					fmt.Print("\r\033[K")
					printTargetResult(o, len(ports), cfg.WAFDetect)
				}
			}
			if verbose {
				progress()
			}
		}(i, target)
	}
	wg.Wait()

	if verbose {
		fmt.Println()
		if ctx.Err() != nil {
			scanner.LogError("Escaneo interrumpido: %d/%d hosts completados", finished, total)
		}
		scanner.LogSuccess("%d de %d hosts respondieron", alive, finished)
	}

	reports := make([]scanner.ScanReport, 0, finished)
	for _, o := range outcomes {
		if o.done {
			reports = append(reports, o.report)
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
				// Solo avisamos si antes respondía; en un /24 la mayoría de
				// IPs nunca responden y sería puro ruido.
				if _, known := previous[r.Target]; known {
					scanner.LogError("[%s] %s no respondió en este ciclo; se mantiene la referencia anterior", stamp, r.Target)
				}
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

// runTarget corre el pipeline (passive recon, WAF, scan) para un único
// objetivo, sin imprimir nada: así se puede llamar desde varias goroutines.
func runTarget(ctx context.Context, cfg *scanner.Config, target string, ports []int) targetOutcome {
	targetCfg := *cfg
	targetCfg.Target = target

	var passiveReport *scanner.PassiveReport
	if cfg.Passive {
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

	report := scanner.RunScan(ctx, &targetCfg, ports)
	report.Passive = passiveReport

	return targetOutcome{report: report, waf: wafResult}
}

// printTargetResult imprime el resultado de un host que respondió.
func printTargetResult(o targetOutcome, portsScanned int, wafRequested bool) {
	if o.report.Passive != nil {
		printPassiveReport(*o.report.Passive)
	}
	printFinalReport(o.report, portsScanned, wafRequested, o.waf)
}

func printMultiScanInfo(cfg *scanner.Config, hosts int, ports []int) {
	mode := "TCP"
	if cfg.UDP {
		mode = "UDP"
	}

	fmt.Printf("  Objetivos  %d hosts (%d en paralelo)\n", hosts, cfg.HostWorkers)
	fmt.Printf("  Puertos    %s\n", scanner.DescribePorts(cfg.PortsRaw, len(ports)))
	fmt.Printf("  Workers    %d por host\n", cfg.Workers)
	fmt.Printf("  Modo       %s\n", mode)
	if cfg.RateLimit > 0 {
		fmt.Printf("  Rate limit %d conexiones/seg (global)\n", cfg.RateLimit)
	}
	printCVEInfo(cfg)
	fmt.Println()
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
	printCVEInfo(cfg)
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
				fmt.Printf("  %-6d  %s   %s\n", r.Port, r.State, r.Service)
			} else {
				fmt.Printf("  %-6d  %s\n", r.Port, r.State)
			}
			printCVEHints(r.CVEHints)
			if r.WebInfo != nil {
				line := fmt.Sprintf("           web: %s %d", r.WebInfo.Scheme, r.WebInfo.StatusCode)
				if r.WebInfo.Server != "" {
					line += fmt.Sprintf("  Server: %s", r.WebInfo.Server)
				}
				if r.WebInfo.PoweredBy != "" {
					line += fmt.Sprintf("  X-Powered-By: %s", r.WebInfo.PoweredBy)
				}
				if r.WebInfo.Generator != "" {
					line += fmt.Sprintf("  Generator: %s", r.WebInfo.Generator)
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