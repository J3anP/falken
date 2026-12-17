//go:build !windows

package scanner

import (
	"errors"
	"syscall"
)

// isAliveError indica si un error de conexión prueba que hay un host del
// otro lado: "connection refused" o "reset" solo los manda una máquina
// viva. "Host unreachable", "network unreachable" o un timeout no.
func isAliveError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}