package scanner

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// LoadTargetsFile lee una lista de objetivos desde un archivo, uno por
// línea (patrón -tL, igual que Nmap/ffuf). Ignora líneas vacías y
// comentarios (#).
func LoadTargetsFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("no se pudo abrir el archivo de targets: %w", err)
	}
	defer f.Close()

	var targets []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("el archivo de targets no tiene entradas válidas")
	}
	return targets, nil
}