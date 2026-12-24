package scanner

import (
	"context"
	"net"
	"testing"
)

// udpListener abre un socket UDP local y devuelve su puerto.
func udpListener(t *testing.T) (*net.UDPConn, int) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, conn.LocalAddr().(*net.UDPAddr).Port
}

func scanUDPState(port int) string {
	results := make(chan Result, 1)
	scanPortUDP(context.Background(), "127.0.0.1", port, 300, results)
	select {
	case r := <-results:
		return r.State
	default:
		return ""
	}
}

func TestScanPortUDPClosedNotReported(t *testing.T) {
	conn, port := udpListener(t)
	conn.Close()

	// Windows y Linux avisan del puerto cerrado con un error distinto de
	// timeout; ese puerto no debe aparecer en los resultados.
	if state := scanUDPState(port); state != "" {
		t.Errorf("puerto cerrado reportado como %q", state)
	}
}

func TestScanPortUDPSilent(t *testing.T) {
	_, port := udpListener(t)

	if state := scanUDPState(port); state != "open|filtered" {
		t.Errorf("puerto sin respuesta: estado %q, se esperaba open|filtered", state)
	}
}

func TestScanPortUDPOpen(t *testing.T) {
	conn, port := udpListener(t)
	go func() {
		buf := make([]byte, 512)
		if _, addr, err := conn.ReadFromUDP(buf); err == nil {
			conn.WriteToUDP([]byte("ok"), addr)
		}
	}()

	if state := scanUDPState(port); state != "open" {
		t.Errorf("puerto con respuesta: estado %q, se esperaba open", state)
	}
}
