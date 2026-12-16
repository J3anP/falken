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
// abierto: código de estado, header Server y el <title> de la página,
// pensado para triage rápido cuando hay muchos puertos web abiertos
// (similar en espíritu a httpx, pero sin dependencias externas).
type WebInfo struct {
	Scheme     string `json:"scheme"`
	StatusCode int    `json:"status_code"`
	Server     string `json:"server,omitempty"`
	Title      string `json:"title,omitempty"`
}

var titleRegex = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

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
		info.Server = resp.Header.Get("Server")

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()

		if m := titleRegex.FindSubmatch(body); m != nil {
			info.Title = strings.TrimSpace(strings.Join(strings.Fields(string(m[1])), " "))
		}

		return info
	}

	return nil
}