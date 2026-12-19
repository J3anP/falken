package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// WebInfo es el resultado de una sonda HTTP(S) ligera contra un puerto
// abierto: código de estado, headers que delatan versiones y el <title> de
// la página, pensado para triage rápido cuando hay muchos puertos web
// abiertos (similar en espíritu a httpx, pero sin dependencias externas).
type WebInfo struct {
	Scheme     string `json:"scheme"`
	StatusCode int    `json:"status_code"`
	Server     string `json:"server,omitempty"`
	PoweredBy  string `json:"powered_by,omitempty"` // X-Powered-By y X-AspNet-Version
	Generator  string `json:"generator,omitempty"`  // <meta name="generator"> (WordPress, Drupal, Joomla...)
	Title      string `json:"title,omitempty"`
}

// VersionEvidence devuelve los textos de la respuesta que pueden contener
// la versión del software, para la correlación de CVEs.
func (w *WebInfo) VersionEvidence() []string {
	if w == nil {
		return nil
	}
	return []string{w.Server, w.PoweredBy, w.Generator}
}

var (
	titleRegex     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	metaTagRegex   = regexp.MustCompile(`(?is)<meta\s[^>]*>`)
	generatorRegex = regexp.MustCompile(`(?is)name\s*=\s*["']?generator["'\s>]`)
	contentRegex   = regexp.MustCompile(`(?is)content\s*=\s*["']([^"']*)["']`)
)

// metaGenerator extrae el contenido de <meta name="generator" ...>, sin
// importar el orden de los atributos.
func metaGenerator(body []byte) string {
	for _, tag := range metaTagRegex.FindAll(body, 50) {
		if !generatorRegex.Match(tag) {
			continue
		}
		if m := contentRegex.FindSubmatch(tag); m != nil {
			return clip(strings.TrimSpace(string(m[1])), 100)
		}
	}
	return ""
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// ProbeWeb intenta una petición GET a "/" contra target:port, primero por
// HTTPS y luego por HTTP si la primera falla. No verifica el certificado
// (InsecureSkipVerify) porque el objetivo es triage, no validación TLS.
// Devuelve nil si ninguno de los dos esquemas respondió (puerto no-HTTP).
func ProbeWeb(ctx context.Context, target string, port int, timeoutMs int) *WebInfo {
	client := &http.Client{
		Timeout: time.Duration(timeoutMs*2) * time.Millisecond,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	for _, scheme := range []string{"https", "http"} {
		url := fmt.Sprintf("%s://%s:%d/", scheme, target, port)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			continue
		}

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		info := &WebInfo{Scheme: scheme, StatusCode: resp.StatusCode}
		info.Server = clip(resp.Header.Get("Server"), 100)
		var powered []string
		for _, h := range []string{"X-Powered-By", "X-AspNet-Version"} {
			if v := strings.TrimSpace(resp.Header.Get(h)); v != "" {
				if h == "X-AspNet-Version" {
					v = "ASP.NET " + v
				}
				powered = append(powered, v)
			}
		}
		info.PoweredBy = clip(strings.Join(powered, ", "), 100)

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		info.Generator = metaGenerator(body)

		if m := titleRegex.FindSubmatch(body); m != nil {
			info.Title = strings.TrimSpace(strings.Join(strings.Fields(string(m[1])), " "))
		}

		return info
	}

	return nil
}