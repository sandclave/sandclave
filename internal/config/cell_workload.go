package config

import (
	"slices"
	"strings"
)

// AllowsCell prevents accidentally provisioning a demo on a managed fleet
// (or a paying tenant on a disposable demo host). Unset keeps OSS defaults.
func (c CellsConfig) AllowsCell(id, plan string, labels []string) bool {
	switch c.Workload {
	case "":
		return true
	case "demo":
		return plan == "demo" && id != "" && len(labels) == 1 && labels[0] == "browser:"+id
	case "production":
		return !strings.EqualFold(strings.TrimSpace(plan), "demo") && !browserLabels(labels)
	default:
		return false
	}
}

func browserLabels(labels []string) bool {
	for _, raw := range labels {
		l := strings.ToLower(strings.TrimSpace(raw))
		if l == "unkernel" || strings.HasPrefix(l, "browser:") || strings.HasPrefix(l, "cell:") {
			return true
		}
	}
	return false
}

// AllowsWorker checks the server-issued labels, never the poll body's claims.
func (c CellsConfig) AllowsWorker(labels []string) bool {
	switch c.Workload {
	case "":
		return true
	case "production":
		if browserLabels(labels) {
			return false
		}
		for _, required := range c.WorkerLabelsForPlan("") {
			if !slices.Contains(labels, required) {
				return false
			}
		}
		return true
	case "demo":
		return len(labels) == 2 && slices.Contains(labels, "unkernel") && slices.ContainsFunc(labels, func(l string) bool {
			return strings.HasPrefix(l, "browser:") && len(l) > len("browser:")
		})
	default:
		return false
	}
}
