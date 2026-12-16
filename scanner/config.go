package scanner

import (
	"flag"
	"fmt"
	"os"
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
	TargetsFile   string // -tL
	ScopeFile     string // --scope-file
	DiffOld       string // --diff-old
	DiffNew       string // --diff-new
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

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Uso: %s -t <target> -p <ports> [opciones]\n\n", os.Args[0])
		flag.PrintDefaults()
	}

	flag.Parse()

	diffMode := cfg.DiffOld != "" && cfg.DiffNew != ""
	if cfg.Target == "" && cfg.TargetsFile == "" && !diffMode {
		flag.Usage()
		os.Exit(1)
	}
	return cfg
}