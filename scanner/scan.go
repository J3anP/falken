package scanner

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Result struct {
	Port     int        `json:"port"`
	State    string     `json:"state"`
	Service  string     `json:"service,omitempty"`
	CVEHints []CVEMatch `json:"cve_hints,omitempty"`
	WebInfo  *WebInfo   `json:"web_info,omitempty"`
}

type ScanReport struct {
	Target      string         `json:"target"`
	HostAlive   bool           `json:"host_alive"`
	StartTime   time.Time      `json:"start_time"`
	Duration    string         `json:"duration"`
	Interrupted bool           `json:"interrupted,omitempty"`
	OpenPorts   []Result       `json:"open_ports"`
	Passive     *PassiveReport `json:"passive_recon,omitempty"`
}

const barWidth = 30

func renderProgressBar(current, total int, open int64) string {
	pct := float64(current) / float64(total)
	filled := int(pct * barWidth)
	bar := strings.Repeat("#", filled) + strings.Repeat(".", barWidth-filled)
	return fmt.Sprintf("\r[%s] %3.0f%%  %d/%d puertos  %d abiertos", bar, pct*100, current, total, open)
}

func RunScan(ctx context.Context, cfg *Config, ports []int) ScanReport {
	start := time.Now()

	if !cfg.SkipDiscovery {
		alive := IsHostAlive(ctx, cfg.Target, cfg.Timeout)
		if !alive {
			return ScanReport{
				Target: cfg.Target, HostAlive: false,
				StartTime: start, Duration: time.Since(start).Round(time.Millisecond).String(),
			}
		}
	}

	total := len(ports)
	jobs := make(chan int, total)
	results := make(chan Result, total)
	var wg sync.WaitGroup
	var scanned int64
	var openCount int64

	limiter := cfg.sharedLimiter
	if limiter == nil && cfg.RateLimit > 0 {
		interval := time.Second / time.Duration(cfg.RateLimit)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		limiter = ticker.C
	}

	done := make(chan struct{})
	if !cfg.Quiet {
		go func() {
			ticker := time.NewTicker(150 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					n := atomic.LoadInt64(&scanned)
					o := atomic.LoadInt64(&openCount)
					fmt.Print(renderProgressBar(int(n), total, o))
				case <-done:
					return
				}
			}
		}()
	}

	for i := 0; i < cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case port, ok := <-jobs:
					if !ok {
						return
					}
					if limiter != nil {
						select {
						case <-limiter:
						case <-ctx.Done():
							return
						}
					}
					if cfg.UDP {
						scanPortUDP(ctx, cfg.Target, port, cfg.Timeout, results)
					} else {
						scanPortTCP(ctx, cfg.Target, port, cfg.Timeout, cfg.GrabBanners, cfg.WebTriage, results)
					}
					atomic.AddInt64(&scanned, 1)
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, p := range ports {
			select {
			case jobs <- p:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(done)
		close(results)
	}()

	var open []Result
	for r := range results {
		open = append(open, r)
		atomic.AddInt64(&openCount, 1)
	}

	if !cfg.Quiet {
		fmt.Print(renderProgressBar(total, total, atomic.LoadInt64(&openCount)))
		fmt.Println()
	}

	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })

	return ScanReport{
		Target:      cfg.Target,
		HostAlive:   true,
		StartTime:   start,
		Duration:    time.Since(start).Round(time.Millisecond).String(),
		Interrupted: ctx.Err() != nil,
		OpenPorts:   open,
	}
}

func scanPortTCP(ctx context.Context, target string, port int, timeoutMs int, grabBanner bool, webTriage bool, results chan<- Result) {
	address := fmt.Sprintf("%s:%d", target, port)
	timeout := time.Duration(timeoutMs) * time.Millisecond

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", address)
	if err != nil {
		return
	}
	conn.Close()

	res := Result{Port: port, State: "open"}
	if grabBanner {
		res.Service = GrabBanner(ctx, target, port, timeoutMs)
	}
	// Con -wt siempre se sondea HTTP. Con -sV también, si el banner no dice
	// nada útil (servicio callado, solo la línea de estado HTTP o el
	// certificado TLS): la versión de un servidor web está en sus headers.
	// La sonda automática usa la mitad del tiempo de -wt (ProbeWeb lo
	// duplica) para no demorar demasiado en puertos callados que no son web.
	switch {
	case webTriage:
		res.WebInfo = ProbeWeb(ctx, target, port, timeoutMs)
	case grabBanner && needsHTTPProbe(port, res.Service):
		res.WebInfo = ProbeWeb(ctx, target, port, (timeoutMs+1)/2)
	}
	if grabBanner {
		if res.WebInfo != nil && res.WebInfo.Server != "" && (res.Service == "" || strings.HasPrefix(res.Service, "HTTP/")) {
			res.Service = res.WebInfo.Scheme + " · " + res.WebInfo.Server
		}
		res.CVEHints = CorrelateCVEs(append([]string{res.Service}, res.WebInfo.VersionEvidence()...)...)
	}
	results <- res
}

// silentNonHTTP son puertos de servicios que no hablan primero y que no
// son HTTP: sondearlos con HTTP solo agregaría esperas.
var silentNonHTTP = map[int]bool{
	53: true, 88: true, 111: true, 135: true, 139: true, 389: true, 445: true,
	1433: true, 1521: true, 2049: true, 3389: true, 5432: true, 5900: true,
	6379: true, 11211: true, 27017: true,
}

func needsHTTPProbe(port int, banner string) bool {
	if silentNonHTTP[port] {
		return false
	}
	return banner == "" || strings.HasPrefix(banner, "HTTP/") || strings.HasPrefix(banner, "TLS cert:")
}