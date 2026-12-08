package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var validRuleCodeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._!-]*$`)

const defaultDLCDatURL = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"

type BuildConfig struct {
	Repo              string               `yaml:"repo"`
	Branch            string               `yaml:"branch"`
	ShadowrocketBase  string               `yaml:"shadowrocket_base_url"`
	DLCDatURL         string               `yaml:"dlc_dat_url"`
	StrictParity      bool                 `yaml:"strict_parity"`
	Geosite           []RuleSpec           `yaml:"geosite"`
	GeoIP             []RuleSpec           `yaml:"geoip"`
	ShadowrocketConfs []ShadowrocketConfIn `yaml:"shadowrocket_confs"`
}

type RuleSpec struct {
	Code         string       `yaml:"code"`
	Label        string       `yaml:"label"`
	Group        string       `yaml:"group"`
	DomainSet    bool         `yaml:"domainset"`
	StrictParity *bool        `yaml:"strict_parity,omitempty"`
	Sources      []SourceSpec `yaml:"sources"`
	Include      []string     `yaml:"include"`
	Exclude      []string     `yaml:"exclude"`
}

type SourceSpec struct {
	URL    string `yaml:"url"`
	File   string `yaml:"file"`
	Format string `yaml:"format"` // auto, surge-list, domain-list, domainset, cidr, dlc-dat
	Tag    string `yaml:"tag"`    // category tag inside dlc.dat when format is dlc-dat (e.g. "openai", "category-ads-all")
	Attr   string `yaml:"attr"`   // optional @attr filter for domain-list / dlc-dat (e.g. "cn", "!cn")
}

type ShadowrocketConfIn struct {
	Name     string `yaml:"name"`
	Template string `yaml:"template"`
	Output   string `yaml:"output"` // relative under shadowrocket/conf/
}

func loadBuildConfig(path string) (*BuildConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := &BuildConfig{
		Branch:       "release",
		StrictParity: true,
	}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse yaml %s: %w", path, err)
	}
	cfg.Repo = strings.Trim(strings.TrimSpace(cfg.Repo), "/")
	cfg.Branch = strings.Trim(strings.TrimSpace(cfg.Branch), "/")
	if cfg.Branch == "" {
		cfg.Branch = "release"
	}
	cfg.ShadowrocketBase = strings.TrimRight(strings.TrimSpace(cfg.ShadowrocketBase), "/")
	if cfg.ShadowrocketBase == "" && cfg.Repo != "" {
		cfg.ShadowrocketBase = fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s@%s", cfg.Repo, cfg.Branch)
	}
	cfg.DLCDatURL = strings.TrimSpace(cfg.DLCDatURL)
	if cfg.DLCDatURL == "" {
		cfg.DLCDatURL = defaultDLCDatURL
	}
	if err := validateRuleSpecs("geosite", cfg.Geosite); err != nil {
		return nil, err
	}
	if err := validateRuleSpecs("geoip", cfg.GeoIP); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validateRuleSpecs(kind string, specs []RuleSpec) error {
	seen := make(map[string]struct{}, len(specs))
	for i := range specs {
		specs[i].Code = strings.ToLower(strings.TrimSpace(specs[i].Code))
		if !validRuleCodeRe.MatchString(specs[i].Code) {
			return fmt.Errorf("%s[%d]: invalid code %q", kind, i, specs[i].Code)
		}
		if _, dup := seen[specs[i].Code]; dup {
			return fmt.Errorf("%s: duplicate rule code %q", kind, specs[i].Code)
		}
		seen[specs[i].Code] = struct{}{}
		if strings.TrimSpace(specs[i].Label) == "" {
			specs[i].Label = kind + ":" + specs[i].Code
		}
		if strings.TrimSpace(specs[i].Group) == "" {
			specs[i].Group = "默认"
		}
		for j := range specs[i].Include {
			specs[i].Include[j] = strings.ToLower(strings.TrimSpace(specs[i].Include[j]))
		}
		for j := range specs[i].Exclude {
			specs[i].Exclude[j] = strings.ToLower(strings.TrimSpace(specs[i].Exclude[j]))
		}
	}
	return nil
}
