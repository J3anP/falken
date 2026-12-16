package scanner

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// defaultConfigPath es el perfil que se carga solo si existe y no se pasó
// --config: ~/.falken.conf
func defaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".falken.conf")
}

// flagAliases agrupa los flags que escriben en la misma variable (forma
// corta y larga). Si el usuario pasa cualquiera de los dos por CLI, el
// archivo de configuración no debe pisar ese valor.
var flagAliases = map[string]string{
	"t": "target", "target": "t",
	"p": "ports", "ports": "p",
	"w": "workers", "workers": "w",
	"o": "output", "output": "o",
}

func setExplicitly(key string, explicit map[string]bool) bool {
	if explicit[key] {
		return true
	}
	if alias, ok := flagAliases[key]; ok && explicit[alias] {
		return true
	}
	return false
}

// applyConfigFile lee un archivo "clave = valor" donde cada clave es el
// nombre de un flag (workers, timeout, rate, scope-file, sV, wt, ...) y lo
// aplica como valor por defecto. Lo que se pase explícitamente por línea
// de comandos siempre gana sobre el archivo. Líneas vacías y # se ignoran.
func applyConfigFile(path string, explicit map[string]bool) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("no se pudo abrir el archivo de configuración: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("%s:%d: se esperaba 'clave = valor'", path, lineNo)
		}
		key = strings.TrimPrefix(strings.TrimSpace(key), "-")
		value = strings.Trim(strings.TrimSpace(value), `"`)

		if key == "config" {
			return fmt.Errorf("%s:%d: 'config' no se puede usar dentro del archivo de configuración", path, lineNo)
		}
		if flag.Lookup(key) == nil {
			return fmt.Errorf("%s:%d: opción desconocida %q", path, lineNo, key)
		}
		if setExplicitly(key, explicit) {
			continue
		}
		if err := flag.Set(key, value); err != nil {
			return fmt.Errorf("%s:%d: valor inválido para %q: %w", path, lineNo, key, err)
		}
	}
	return sc.Err()
}