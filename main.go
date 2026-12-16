package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"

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

	var reports []scanner.ScanReport

	for _, target := range targets {
		if scope != nil && !scope.Allows(target) {
			scanner.LogError("Objetivo fuera de scope, se omite: %s", target)
			continue
		}

		report := runTargetPipeline(ctx, cfg, target, ports)
		reports = append(reports, report)

		if ctx.Err() != nil {
			break
		}
	}

	if cfg.OutputPath != "" {
		if err := exportReports(reports, cfg.OutputPath); err != nil {
			scanner.LogError("%v", err)
			os.Exit(1)
		}
		scanner.LogSuccess("Resultados exportados a %s", cfg.OutputPath)
	}
}

// resolveTargets devuelve la lista de objetivos a escanear: ya sea el
// único objetivo pasado por -t, o todos los que vengan en el archivo -tL.
func resolveTargets(cfg *scanner.Config) ([]string, error) {
	if cfg.TargetsFile != "" {
		return scanner.LoadTargetsFile(cfg.TargetsFile)
	}
	return []string{cfg.Target}, nil
}

// runTargetPipeline corre todo el pipeline (passive recon, WAF, scan,
// reporte por terminal) para un único objetivo.
func runTargetPipeline(ctx context.Context, cfg *scanner.Config, target string, ports []int) scanner.ScanReport {
	targetCfg := *cfg
	targetCfg.Target = target

	printScanInfo(&targetCfg, ports)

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

	if !cfg.SkipDiscovery {
		scanner.LogInfo("Verificando host...")
	}

	report := scanner.RunScan(ctx, &targetCfg, ports)
	report.Passive = passiveReport

	if !report.HostAlive {
		scanner.LogError("Host no responde (usa -Pn para forzar el escaneo): %s", target)
		return report
	}

	if passiveReport != nil {
		printPassiveReport(*passiveReport)
	}

	printFinalReport(report, len(ports), cfg.WAFDetect, wafResult)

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
				fmt.Printf("    + %-6d\n", r.Port)
			}
		}
	}

	if len(d.ClosedPorts) > 0 {
		fmt.Printf("  Puertos cerrados (%d):\n", len(d.ClosedPorts))
		for _, r := range d.ClosedPorts {
			fmt.Printf("    - %-6d  (antes: %s)\n", r.Port, r.Service)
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
		}
	}

	fmt.Println(separator)
}