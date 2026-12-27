package audit

import (
	"strings"

	"github.com/andrew-ships-stuff/caphe/internal/compiler"
	capheruntime "github.com/andrew-ships-stuff/caphe/internal/runtime"
)

type ScannerCoverage struct {
	TaskID            string                  `json:"taskId"`
	Scanner           string                  `json:"scanner"`
	Status            capheruntime.TaskStatus `json:"status"`
	Availability      string                  `json:"availability"`
	ToolVersion       string                  `json:"toolVersion"`
	RuleDataIdentity  string                  `json:"ruleDataIdentity"`
	ConfiguredRuleset string                  `json:"configuredRuleset,omitempty"`
	PackVersion       string                  `json:"packVersion,omitempty"`
	PackDigest        string                  `json:"packDigest,omitempty"`
	RuleCount         int                     `json:"ruleCount,omitempty"`
	PackEngineVersion string                  `json:"packEngineVersion,omitempty"`
	Reason            string                  `json:"reason,omitempty"`
	FindingCount      int                     `json:"findingCount"`
}

type Coverage struct {
	Complete    bool              `json:"complete"`
	Succeeded   []string          `json:"succeeded"`
	Unavailable []string          `json:"unavailable"`
	Failed      []string          `json:"failed"`
	Scanners    []ScannerCoverage `json:"scanners,omitempty"`
}

func scanCoverage(plan *compiler.Plan, tasks []capheruntime.TaskResult) Coverage {
	c := Coverage{Succeeded: []string{}, Unavailable: []string{}, Failed: []string{}, Scanners: []ScannerCoverage{}}
	byID := make(map[string]capheruntime.TaskResult, len(tasks))
	for _, task := range tasks {
		byID[task.ID] = task
	}
	for _, selected := range plan.Tasks {
		if !strings.HasPrefix(selected.Uses, "scanner.") {
			continue
		}
		task, present := byID[selected.ID]
		observed := ScannerCoverage{TaskID: selected.ID, Scanner: selected.Uses, Status: task.Status, Availability: "unknown", ToolVersion: "unknown", RuleDataIdentity: "unknown", FindingCount: task.FindingCount}
		if !present {
			observed.Status = capheruntime.StatusPending
			observed.Reason = "no task result"
		}
		if task.ToolVersion != "" {
			observed.ToolVersion = task.ToolVersion
		}
		if ruleset, ok := selected.With["ruleset"].(string); ok {
			observed.ConfiguredRuleset = ruleset
		}
		if selected.RulePack != nil {
			observed.ConfiguredRuleset = selected.RulePack.Reference
			observed.RuleDataIdentity = selected.RulePack.Status
			observed.PackVersion = selected.RulePack.Version
			observed.PackDigest = selected.RulePack.Digest
			observed.RuleCount = selected.RulePack.RuleCount
			observed.PackEngineVersion = selected.RulePack.EngineVersion
		}
		if task.Status == capheruntime.StatusSucceeded {
			observed.Availability = "available"
		} else if task.ErrorClass == "tool_unavailable" {
			observed.Availability = "unavailable"
		}
		if task.Error != "" {
			observed.Reason = boundedCoverageReason(task.Error)
		} else if task.ErrorClass != "" {
			observed.Reason = task.ErrorClass
		}
		c.Scanners = append(c.Scanners, observed)
		switch task.Status {
		case capheruntime.StatusSucceeded:
			c.Succeeded = append(c.Succeeded, selected.ID)
		case capheruntime.StatusSkipped:
			if task.ErrorClass == "tool_unavailable" {
				c.Unavailable = append(c.Unavailable, selected.ID)
			} else {
				c.Failed = append(c.Failed, selected.ID)
			}
		default:
			c.Failed = append(c.Failed, selected.ID)
		}
	}
	c.Complete = len(c.Succeeded) > 0 && len(c.Unavailable) == 0 && len(c.Failed) == 0
	return c
}

func boundedCoverageReason(value string) string {
	runes := []rune(strings.TrimSpace(value))
	if len(runes) > 512 {
		return string(runes[:512])
	}
	return string(runes)
}
