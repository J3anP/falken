package scanner

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// ServiceChange describe un puerto cuyo estado o servicio detectado cambió
// entre dos escaneos del mismo objetivo.
type ServiceChange struct {
	Port   int    `json:"port"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// DiffResult es el resultado de comparar dos reportes JSON de un mismo
// objetivo, típicamente generados en momentos distintos — útil para
// monitoreo continuo (detectar nuevos puertos expuestos, servicios que
// cambiaron de versión, puertos que se cerraron).
type DiffResult struct {
	Target         string          `json:"target"`
	NewPorts       []Result        `json:"new_ports,omitempty"`
	ClosedPorts    []Result        `json:"closed_ports,omitempty"`
	ChangedPorts   []ServiceChange `json:"changed_ports,omitempty"`
	UnchangedPorts int             `json:"unchanged_ports"`
}

func loadReportFromFile(path string) (ScanReport, error) {
	var report ScanReport
	data, err := os.ReadFile(path)
	if err != nil {
		return report, fmt.Errorf("no se pudo leer %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return report, fmt.Errorf("no se pudo parsear %s como reporte JSON de Falken: %w", path, err)
	}
	return report, nil
}

// DiffReports carga dos reportes JSON previamente exportados con -o y
// calcula las diferencias entre ellos: puertos nuevos, puertos cerrados y
// puertos cuyo banner de servicio cambió (posible actualización, downgrade,
// o reemplazo del servicio).
func DiffReports(oldPath, newPath string) (DiffResult, error) {
	oldReport, err := loadReportFromFile(oldPath)
	if err != nil {
		return DiffResult{}, err
	}
	newReport, err := loadReportFromFile(newPath)
	if err != nil {
		return DiffResult{}, err
	}
	return DiffScanReports(oldReport, newReport), nil
}

// HasChanges indica si el diff tiene algo que valga la pena reportar.
func (d DiffResult) HasChanges() bool {
	return len(d.NewPorts) > 0 || len(d.ClosedPorts) > 0 || len(d.ChangedPorts) > 0
}

// DiffScanReports compara dos reportes ya cargados en memoria. Es lo que
// usa el modo --watch para comparar un ciclo contra el anterior.
func DiffScanReports(oldReport, newReport ScanReport) DiffResult {
	var result DiffResult

	result.Target = newReport.Target
	if result.Target == "" {
		result.Target = oldReport.Target
	}

	oldByPort := make(map[int]Result, len(oldReport.OpenPorts))
	for _, r := range oldReport.OpenPorts {
		oldByPort[r.Port] = r
	}
	newByPort := make(map[int]Result, len(newReport.OpenPorts))
	for _, r := range newReport.OpenPorts {
		newByPort[r.Port] = r
	}

	for port, newRes := range newByPort {
		oldRes, existed := oldByPort[port]
		if !existed {
			result.NewPorts = append(result.NewPorts, newRes)
			continue
		}
		if oldRes.Service != newRes.Service {
			result.ChangedPorts = append(result.ChangedPorts, ServiceChange{
				Port:   port,
				Before: oldRes.Service,
				After:  newRes.Service,
			})
		} else {
			result.UnchangedPorts++
		}
	}

	for port, oldRes := range oldByPort {
		if _, stillOpen := newByPort[port]; !stillOpen {
			result.ClosedPorts = append(result.ClosedPorts, oldRes)
		}
	}

	sort.Slice(result.NewPorts, func(i, j int) bool { return result.NewPorts[i].Port < result.NewPorts[j].Port })
	sort.Slice(result.ClosedPorts, func(i, j int) bool { return result.ClosedPorts[i].Port < result.ClosedPorts[j].Port })
	sort.Slice(result.ChangedPorts, func(i, j int) bool { return result.ChangedPorts[i].Port < result.ChangedPorts[j].Port })

	return result
}