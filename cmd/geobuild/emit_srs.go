package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

type singBoxRuleSetJSON struct {
	Version int                 `json:"version"`
	Rules   []singBoxRuleObject `json:"rules"`
}

type singBoxRuleObject struct {
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
}

func buildSingBoxJSON(kind string, final FinalRuleSet) ([]byte, error) {
	rule := singBoxRuleObject{}
	if kind == "geosite" {
		rule.Domain = final.Full
		rule.DomainSuffix = final.Suffix
		rule.DomainKeyword = final.Keyword
		rule.DomainRegex = final.Regex
	} else {
		cidrs := make([]string, 0, len(final.CIDRs))
		for _, p := range final.CIDRs {
			cidrs = append(cidrs, p.String())
		}
		rule.IPCIDR = cidrs
	}
	rules := []singBoxRuleObject{}
	if final.Count() > 0 {
		rules = append(rules, rule)
	}
	doc := singBoxRuleSetJSON{
		Version: 2,
		Rules:   rules,
	}
	return json.Marshal(doc)
}

func compileSRS(singBoxBin, kind string, final FinalRuleSet, destPath string) ([]byte, error) {
	rawJSON, err := buildSingBoxJSON(kind, final)
	if err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "geobuild-srs-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	srcJSON := filepath.Join(tmpDir, "rule.json")
	if err := os.WriteFile(srcJSON, rawJSON, 0o644); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return nil, err
	}
	cmd := exec.Command(singBoxBin, "rule-set", "compile", "--output", destPath, srcJSON)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("sing-box rule-set compile (%s): %w: %s", destPath, err, stderr.String())
	}
	return os.ReadFile(destPath)
}
