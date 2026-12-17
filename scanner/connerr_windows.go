//go:build windows

package scanner

import (
	"errors"
	"syscall"
)

// Códigos de Winsock: WSAECONNREFUSED y WSAECONNRESET.
const (
	wsaeConnRefused syscall.Errno = 10061
	wsaeConnReset   syscall.Errno = 10054
)

// isAliveError indica si un error de conexión prueba que hay un host del
// otro lado: "connection refused" o "reset" solo los manda una máquina
// viva. "Host unreachable", "network unreachable" o un timeout no.
func isAliveError(err error) bool {
	return errors.Is(err, wsaeConnRefused) || errors.Is(err, wsaeConnReset)
}