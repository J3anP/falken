package scanner

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestProbeWeb(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "falken-test/1.0")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("<html><head><TITLE>\n  Panel   de\n Admin </TITLE></head></html>"))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	info := ProbeWeb(context.Background(), host, port, 1000)
	if info == nil {
		t.Fatal("ProbeWeb devolvió nil contra un servidor HTTP")
	}
	if info.Scheme != "http" || info.StatusCode != 403 || info.Server != "falken-test/1.0" {
		t.Errorf("info = %+v", info)
	}
	// El título se normaliza: sin saltos de línea ni espacios repetidos.
	if info.Title != "Panel de Admin" {
		t.Errorf("Title = %q, want %q", info.Title, "Panel de Admin")
	}
}

func TestProbeWebHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<title>Seguro</title>"))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	info := ProbeWeb(context.Background(), host, port, 1000)
	if info == nil || info.Scheme != "https" || info.Title != "Seguro" {
		t.Errorf("info = %+v, esperaba https con título 'Seguro' (certificado autofirmado)", info)
	}
}

func TestProbeWebPuertoNoHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	if info := ProbeWeb(context.Background(), "127.0.0.1", port, 500); info != nil {
		t.Errorf("un servicio no-HTTP debería devolver nil, got %+v", info)
	}
}