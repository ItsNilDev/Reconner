package scheduler

import (
	"fmt"
	"sort"
	"strings"
)

// This file holds the watch-tier skipped-module reporting summary (T9), grouped
// by category so the message stays readable while every skipped module stays
// visible. The deep tier keeps its own message format.

// watchModuleGroup is one category of skipped modules.
type watchModuleGroup struct {
	Category string
	Modules  []string
}

// watchModuleCategory maps a module id to the category it belongs to. The
// categories mirror how the deep pipeline reads to an operator: what was
// discovered, what was crawled, what was attacked, what was checked, what was
// fingerprinted.
func watchModuleCategory(module string) string {
	switch module {
	case ModuleJSAnalysis, ModuleJSEndpoints, ModuleParamDiscovery, ModuleTimeMachine,
		ModuleParamReflection, ModuleParamFuzz, ModuleAPIDataExposure:
		return "analysis"
	case ModuleHeadlessCrawl, ModuleDirDiscovery, ModuleBackupDiscovery:
		return "crawling"
	case ModuleNuclei, ModuleDAST, ModuleXSS, ModuleDOMXSS, ModuleVulnScan, ModuleSQLi,
		ModuleSSRF, ModuleLFI, ModuleSSTI, ModuleCSTI, ModuleCmdi, ModuleCSRF, ModuleXXE,
		ModuleFileUpload, ModuleIDOR, ModuleJWT, ModuleAuthz, ModuleATO, ModuleNoSQLi,
		ModuleCachePoison:
		return "active testing"
	case ModuleOpenRedirect, ModuleTakeover, ModuleBLH, ModuleCORS, ModuleExposure,
		ModuleRace, ModuleSmuggling:
		return "exposure checks"
	case ModuleOAST:
		return "out-of-band"
	case ModulePassive, ModuleIntel, ModuleShodan, ModuleOriginIP:
		return "external intelligence"
	case ModuleWPDetect, ModuleWPEnum, ModuleWPUsers, ModuleWPConfig, ModuleWPBackups,
		ModuleWPEndpoints, ModuleWPMisconfig, ModuleWPCredAudit, ModuleWPVulns:
		return "wordpress"
	case ModulePortScan, ModuleNetwork, ModuleNetworkBrute, ModuleNetworkBackup,
		ModuleNetworkNucleiOnly, ModuleNetworkIngram, ModuleNetDevices,
		ModuleNetworkInitialAccess, ModuleNetworkBruteSSH, ModuleNetworkBruteFTP,
		ModuleNetworkBruteMySQL, ModuleNetworkBrutePostgres, ModuleNetworkBruteRedis,
		ModuleNetworkBruteRDP, ModuleNetworkBruteVNC, ModuleNetworkBruteTelnet,
		ModuleNetworkBruteSMB:
		return "network"
	case ModuleVerify, ModuleMonitor:
		return "post-processing"
	default:
		return "other"
	}
}

// watchSkippedModuleGroups returns the deep-only modules of a watch round,
// grouped by category. The order of the groups is stable.
func watchSkippedModuleGroups() []watchModuleGroup {
	byCategory := map[string][]string{}
	for _, m := range AllModules {
		if m == ModuleSubdomainEnum || m == ModuleHTTPProbe {
			continue // the watch tier runs exactly these two
		}
		cat := watchModuleCategory(m)
		byCategory[cat] = append(byCategory[cat], m)
	}
	cats := make([]string, 0, len(byCategory))
	for c := range byCategory {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	out := make([]watchModuleGroup, 0, len(cats))
	for _, c := range cats {
		out = append(out, watchModuleGroup{Category: c, Modules: byCategory[c]})
	}
	return out
}

// watchModulesSkippedSummary is the short report: one line per category, with a
// long category truncated. It goes into the task log AND the watch Telegram
// message. Nothing is silently dropped — the category count is always visible.
func watchModulesSkippedSummary() string {
	groups := watchSkippedModuleGroups()
	if len(groups) == 0 {
		return ""
	}
	total := 0
	lines := make([]string, 0, len(groups))
	for _, g := range groups {
		total += len(g.Modules)
		names := g.Modules
		suffix := ""
		if len(names) > 8 {
			names = names[:8]
			suffix = fmt.Sprintf(" +%d more", len(g.Modules)-8)
		}
		lines = append(lines, fmt.Sprintf("%s (%d): %s%s", g.Category, len(g.Modules), strings.Join(names, ", "), suffix))
	}
	return fmt.Sprintf("Skipped %d deep-only module(s) — %s", total, strings.Join(lines, "; "))
}

// watchModulesSkippedFull is the complete module list. It goes into the task
// log only — a Telegram message with 45 module names is noise.
func watchModulesSkippedFull() string {
	groups := watchSkippedModuleGroups()
	if len(groups) == 0 {
		return ""
	}
	var b strings.Builder
	for _, g := range groups {
		fmt.Fprintf(&b, "%s (%d): %s\n", g.Category, len(g.Modules), strings.Join(g.Modules, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}
