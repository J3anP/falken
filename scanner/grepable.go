package scanner

import (
	"fmt"
	"os"
	"strings"
)

// ExportGrepable escribe una lista plana "target:puerto<TAB>servicio" (una
// línea por puerto abierto), pensada para encadenar Falken con otras
// herramientas vía pipe (nuclei, httpx, awk, etc.) en vez de parsear JSON.
func ExportGrepable(reports []ScanReport, path string) error {
	var sb strings.Builder

	for _, r := range reports {
		for _, p := range r.OpenPorts {
			sb.WriteString(fmt.Sprintf("%s:%d", r.Target, p.Port))
			if p.Service != "" {
				sb.WriteString("\t" + p.Service)
			}
			sb.WriteString("\n")
		}
	}

	return os.WriteFile(path, []byte(sb.String()), 0644)
}