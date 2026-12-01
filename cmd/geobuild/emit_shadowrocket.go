package main

import (
	"fmt"
	"strings"
)

func renderShadowrocketList(kind, code, version string, final FinalRuleSet) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# Name: %s:%s\n", kind, code)
	fmt.Fprintf(&b, "# Version: %s\n", version)
	fmt.Fprintf(&b, "# Count: %d\n", final.ShadowrocketCount())
	if final.DroppedRegex > 0 {
		fmt.Fprintf(&b, "# Dropped-Regex: %d\n", final.DroppedRegex)
	}
	if kind == "geosite" {
		for _, d := range final.Full {
			b.WriteString("DOMAIN,")
			b.WriteString(d)
			b.WriteByte('\n')
		}
		for _, d := range final.Suffix {
			b.WriteString("DOMAIN-SUFFIX,")
			b.WriteString(d)
			b.WriteByte('\n')
		}
		for _, kw := range final.Keyword {
			b.WriteString("DOMAIN-KEYWORD,")
			b.WriteString(kw)
			b.WriteByte('\n')
		}
	} else {
		for _, p := range final.CIDRs {
			if p.Addr().Is4() {
				b.WriteString("IP-CIDR,")
			} else {
				b.WriteString("IP-CIDR6,")
			}
			b.WriteString(p.String())
			b.WriteString(",no-resolve\n")
		}
	}
	return []byte(b.String())
}

// renderShadowrocketDomainSet renders pure-domain DOMAIN-SET format (.suffix / exact).
// Only emitted when there are no keyword or regex rules so matching stays 100% equivalent.
func renderShadowrocketDomainSet(code, version string, final FinalRuleSet) ([]byte, bool) {
	if len(final.Keyword) > 0 || len(final.Regex) > 0 || final.PureDomainCount() == 0 {
		return nil, false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Name: geosite:%s (DOMAIN-SET)\n", code)
	fmt.Fprintf(&b, "# Version: %s\n", version)
	fmt.Fprintf(&b, "# Count: %d\n", final.PureDomainCount())
	for _, d := range final.Full {
		b.WriteString(d)
		b.WriteByte('\n')
	}
	for _, d := range final.Suffix {
		b.WriteByte('.')
		b.WriteString(d)
		b.WriteByte('\n')
	}
	return []byte(b.String()), true
}

func renderShadowrocketConf(tmpl string, baseURL, ruleBaseURL, version, generatedAt string) string {
	base := strings.TrimRight(baseURL, "/")
	ruleBase := strings.TrimRight(ruleBaseURL, "/")
	if ruleBase == "" {
		ruleBase = base
	}
	replacer := strings.NewReplacer(
		"{{BASE_URL}}", base,
		"{{RULE_BASE_URL}}", ruleBase,
		"{{VERSION}}", version,
		"{{GENERATED_AT}}", generatedAt,
	)
	return replacer.Replace(tmpl)
}
