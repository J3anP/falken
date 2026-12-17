package scanner

import (
	"flag"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Los tests registran en el FlagSet global solo los flags que necesitan,
// porque ParseFlags() no se puede llamar más de una vez por proceso.
var (
	testFlagsOnce sync.Once
	testWorkers   int
	testTimeout   int
	testWebTriage bool
)

func registerTestFlags() {
	testFlagsOnce.Do(func() {
		flag.IntVar(&testWorkers, "w", 100, "")
		flag.IntVar(&testWorkers, "workers", 100, "")
		flag.IntVar(&testTimeout, "timeout", 800, "")
		flag.BoolVar(&testWebTriage, "wt", false, "")
	})
	testWorkers, testTimeout, testWebTriage = 100, 800, false
}

func writeConf(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "falken.conf")
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestApplyConfigFile(t *testing.T) {
	registerTestFlags()
	conf := writeConf(t, "# perfil\nworkers = 250\ntimeout = \"1500\"\n-wt = true\n")

	if err := applyConfigFile(conf, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if testWorkers != 250 || testTimeout != 1500 || !testWebTriage {
		t.Errorf("workers=%d timeout=%d wt=%v", testWorkers, testTimeout, testWebTriage)
	}
}

func TestConfigFileNoPisaCLI(t *testing.T) {
	registerTestFlags()
	testWorkers = 9 // como si el usuario hubiera pasado -w 9
	conf := writeConf(t, "workers = 250\n")

	// El usuario pasó la forma corta (-w); el archivo usa la larga.
	if err := applyConfigFile(conf, map[string]bool{"w": true}); err != nil {
		t.Fatal(err)
	}
	if testWorkers != 9 {
		t.Errorf("workers = %d; el valor de la línea de comandos (9) debería ganar", testWorkers)
	}
}

func TestConfigFileErrores(t *testing.T) {
	registerTestFlags()
	cases := map[string]string{
		"opción desconocida": "wokers = 7\n",
		"sin igual":          "workers 7\n",
		"valor inválido":     "workers = muchos\n",
		"config recursivo":   "config = otro.conf\n",
	}
	for name, content := range cases {
		if err := applyConfigFile(writeConf(t, content), map[string]bool{}); err == nil {
			t.Errorf("%s: esperaba error", name)
		}
	}
}