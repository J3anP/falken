package scanner

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestIsAliveError(t *testing.T) {
	// Puerto cerrado en localhost: el kernel responde "connection refused",
	// lo que prueba que hay un host vivo del otro lado.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	_, err = net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		t.Skip("el puerto se reabrió; no se puede probar")
	}
	if !isAliveError(err) {
		t.Errorf("connection refused debería contar como host vivo: %v", err)
	}

	if isAliveError(context.DeadlineExceeded) {
		t.Error("un timeout no debería contar como host vivo")
	}
	if isAliveError(errors.New("no route to host")) {
		t.Error("un error genérico no debería contar como host vivo")
	}
}

func TestIsHostAliveLocalhost(t *testing.T) {
	// Aunque ningún puerto de descubrimiento esté abierto, 127.0.0.1
	// responde "refused" y debe detectarse como vivo.
	if !IsHostAlive(context.Background(), "127.0.0.1", 500) {
		t.Error("127.0.0.1 debería detectarse como vivo")
	}
}