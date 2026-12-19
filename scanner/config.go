package scanner

import (
	"flag"
	"fmt"
	"os"
	"time"
)

// Opciones
type Config struct {
	Target        string
	PortsRaw      string
	Workers       int
	OutputPath    string
	RateLimit     int
	Timeout       int
	GrabBanners   bool // -sV
	SkipDiscovery bool // -Pn
	UDP           bool // -sU
	WAFDetect     bool
	Passive       bool
	TargetsFile   string        // -tL
	ScopeFile     string        // --scope-file
	DiffOld       string        // --diff-old
	DiffNew       string        // --diff-new
	WebTriage     bool          // -wt
	OutputGrep    string        // -oG
	ReportPath    string        // --report
	Watch         time.Duration // --watch
	WatchDir      string        // --watch-dir
	ConfigPath    string        // --config
	HostWorkers   int           // -hw
	UpdateCVEs    bool          // --update-cves
	CVEFile       string        // --cve-file
	CVESource     string        // --cve-source

	// Quiet desactiva la barra de progreso por host (la usa el escaneo de
	// varios hosts en paralelo, que muestra un progreso global).
	Quiet bool

	// sharedLimiter, si no es nil, reemplaza al limitador propio de cada
	// RunScan, para que --rate sea un límite global aunque se escaneen
	// varios hosts a la vez.
	sharedLimiter <-chan time.Time
}

// EnableSharedRateLimit crea un único limitador de --rate para todos los
// escaneos que usen esta Config (o copias de ella). Devuelve la función
// que lo detiene. Si --rate es 0 no hace nada.
func (c *Config) EnableSharedRateLimit() (stop func()) {
	if c.RateLimit <= 0 {
		return func() {}
	}
	ticker := time.NewTicker(time.Second / time.Duration(c.RateLimit))
	c.sharedLimiter = ticker.C
	return func() {
		ticker.Stop()
		c.sharedLimiter = nil
	}
}

func ParseFlags() *Config {
	cfg := &Config{}

	flag.StringVar(&cfg.Target, "t", "", "Target IP or domain")
	flag.StringVar(&cfg.Target, "target", "", "Target IP or domain")

	flag.StringVar(&cfg.PortsRaw, "p", "1-1024", `Port range (e.g. "80,443,1-1024" or "top-100")`)
	flag.StringVar(&cfg.PortsRaw, "ports", "1-1024", `Port range (e.g. "80,443,1-1024" or "top-100")`)

	flag.IntVar(&cfg.Workers, "w", 100, "Number of concurrent workers")
	flag.IntVar(&cfg.Workers, "workers", 100, "Number of concurrent workers")

	flag.StringVar(&cfg.OutputPath, "o", "", "Output JSON file path")
	flag.StringVar(&cfg.OutputPath, "output", "", "Output JSON file path")

	flag.IntVar(&cfg.RateLimit, "rate", 0, "Max connections per second (0 = unlimited)")
	flag.IntVar(&cfg.Timeout, "timeout", 800, "Connection timeout in ms")
	flag.BoolVar(&cfg.GrabBanners, "sV", false, "Enable service/banner detection on open ports")
	flag.BoolVar(&cfg.SkipDiscovery, "Pn", false, "Skip host discovery, treat host as alive")
	flag.BoolVar(&cfg.UDP, "sU", false, "UDP scan mode instead of TCP")

	flag.BoolVar(&cfg.WAFDetect, "waf", false, "Detect WAF/CDN in front of the target via HTTP fingerprinting")
	flag.BoolVar(&cfg.Passive, "passive", false, "Run passive recon: subdomains (crt.sh), DNS records, WHOIS, favicon hash, security headers")

	flag.StringVar(&cfg.TargetsFile, "tL", "", "File with a list of targets (one per line) instead of a single -t")
	flag.StringVar(&cfg.ScopeFile, "scope-file", "", "File defining authorized scope (CIDRs/IPs/domains, one per line) — targets outside scope are skipped")
	flag.StringVar(&cfg.DiffOld, "diff-old", "", "Path to an earlier JSON report (used with --diff-new to diff two scans instead of scanning)")
	flag.StringVar(&cfg.DiffNew, "diff-new", "", "Path to a newer JSON report (used with --diff-old)")

	flag.BoolVar(&cfg.WebTriage, "wt", false, "Lightweight HTTP(S) triage on open ports: status code, Server header, page title")
	flag.StringVar(&cfg.OutputGrep, "oG", "", "Write a simple greppable host:port list to this path, for chaining with other tools")

	flag.StringVar(&cfg.ReportPath, "report", "", "Write a Markdown report (summary, ports, CVE hints, web triage, passive recon) to this path")
	flag.DurationVar(&cfg.Watch, "watch", 0, "Continuous monitoring: re-scan every interval (e.g. 30m, 6h) and only report changes")
	flag.StringVar(&cfg.WatchDir, "watch-dir", "falken-snapshots", "Directory where --watch stores one JSON snapshot per cycle")
	flag.StringVar(&cfg.ConfigPath, "config", "", "Config file with default options (key = value). Defaults to ~/.falken.conf if it exists")
	flag.IntVar(&cfg.HostWorkers, "hw", 5, "Hosts scanned in parallel when there are several targets (CIDR or -tL). Total sockets ≈ hw × workers")

	flag.BoolVar(&cfg.UpdateCVEs, "update-cves", false, "Download the latest CVE signatures from the Falken repo and exit")
	flag.StringVar(&cfg.CVEFile, "cve-file", "", "Extra CVE signatures file (same JSON format), added on top of the official ones")
	flag.StringVar(&cfg.CVESource, "cve-source", DefaultCVESource, "URL that --update-cves downloads signatures from")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Uso: %s -t <target> -p <ports> [opciones]\n\n", os.Args[0])
		flag.PrintDefaults()
	}

	flag.Parse()

	// Perfil de configuración: los flags pasados por CLI tienen prioridad.
	explicit := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	confPath := cfg.ConfigPath
	if confPath == "" {
		if p := defaultConfigPath(); p != "" {
			if _, err := os.Stat(p); err == nil {
				confPath = p
			}
		}
	}
	if confPath != "" {
		if err := applyConfigFile(confPath, explicit); err != nil {
			fmt.Fprintf(os.Stderr, "[-] %v\n", err)
			os.Exit(1)
		}
	}

	if cfg.Workers < 1 {
		cfg.Workers = 1
	}
	if cfg.HostWorkers < 1 {
		cfg.HostWorkers = 1
	}

	diffMode := cfg.DiffOld != "" && cfg.DiffNew != ""
	if cfg.Target == "" && cfg.TargetsFile == "" && !diffMode && !cfg.UpdateCVEs {
		flag.Usage()
		os.Exit(1)
	}
	return cfg
}