package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oschwald/maxminddb-golang/v2"
)

func TestParserStrictParityAndPruning(t *testing.T) {
	ir := newRuleSetIR()
	sample := `
# mixed upstream formats
DOMAIN-SUFFIX,baidu.com
DOMAIN-SUFFIX,sub.baidu.com
DOMAIN,www.baidu.com
DOMAIN,exact.only.com
DOMAIN-KEYWORD,openai
DOMAIN-REGEX,^ad[0-9]+\.bad\.com$
full:api.example.org
domain:example.org
regexp:^foo.*bar$
+.clash-style.net
`
	parseSourceContent("geosite", "auto", "", []byte(sample), ir)
	final := ir.Finalize("geosite", true)

	if final.DroppedRegex != 2 {
		t.Fatalf("DroppedRegex = %d, want 2", final.DroppedRegex)
	}
	if len(final.Regex) != 0 {
		t.Fatalf("strict_parity must drop regexes, got %v", final.Regex)
	}
	// sub.baidu.com and www.baidu.com must be pruned by baidu.com; api.example.org pruned by example.org.
	wantSuffix := []string{"baidu.com", "clash-style.net", "example.org"}
	if strings.Join(final.Suffix, ",") != strings.Join(wantSuffix, ",") {
		t.Fatalf("Suffix = %v, want %v", final.Suffix, wantSuffix)
	}
	wantFull := []string{"exact.only.com"}
	if strings.Join(final.Full, ",") != strings.Join(wantFull, ",") {
		t.Fatalf("Full = %v, want %v", final.Full, wantFull)
	}
	if len(final.Keyword) != 1 || final.Keyword[0] != "openai" {
		t.Fatalf("Keyword = %v", final.Keyword)
	}
	if final.Count() != final.ShadowrocketCount() {
		t.Fatalf("strict_parity counts diverged: %d vs %d", final.Count(), final.ShadowrocketCount())
	}
}

func TestCIDRAggregationV4AndV6(t *testing.T) {
	ir := newRuleSetIR()
	sample := `
IP-CIDR,1.0.0.0/24,no-resolve
1.0.1.0/24
1.0.0.128/25
IP-CIDR6,2001:db8:0::/48,no-resolve
2001:db8:1::/48
`
	parseSourceContent("geoip", "auto", "", []byte(sample), ir)
	final := ir.Finalize("geoip", true)
	if len(final.CIDRs) != 2 {
		t.Fatalf("CIDRs = %v, want 2 merged prefixes", final.CIDRs)
	}
	if final.CIDRs[0] != netip.MustParsePrefix("1.0.0.0/23") {
		t.Fatalf("v4 merged = %v, want 1.0.0.0/23", final.CIDRs[0])
	}
	if final.CIDRs[1] != netip.MustParsePrefix("2001:db8::/47") {
		t.Fatalf("v6 merged = %v, want 2001:db8::/47", final.CIDRs[1])
	}
}

func TestEndToEndBuildWithExcludeDatShadowrocketAndConf(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("custom/openai.txt", "domain:openai.com\ndomain:chatgpt.com\nfull:r.bing.com\n")
	mustWrite("custom/cn.txt", "domain:baidu.com\ndomain:openai.com\ndomain:r.bing.com\nregexp:^ignore.*$\n")
	mustWrite("custom/cn-ip.txt", "1.0.0.0/24\n1.0.1.0/24\n")
	mustWrite("templates/sr.conf.tmpl", "# {{VERSION}}\nDOMAIN-SET,{{BASE_URL}}/shadowrocket/domainset/cn.txt,DIRECT\nRULE-SET,{{BASE_URL}}/shadowrocket/geoip/cn.list,DIRECT\n")
	mustWrite("sources.yaml", `
repo: xiaoyonghaoe/geo-rules
branch: release
strict_parity: true
geosite:
  - code: openai
    label: OpenAI
    group: AI
    sources:
      - file: custom/openai.txt
  - code: cn
    label: 中国大陆
    group: 直连
    domainset: true
    sources:
      - file: custom/cn.txt
    exclude: [openai]
geoip:
  - code: cn
    label: 中国大陆 IP
    group: 直连
    sources:
      - file: custom/cn-ip.txt
shadowrocket_confs:
  - name: default
    template: templates/sr.conf.tmpl
    output: shadowrocket.conf
`)

	outDir := filepath.Join(dir, "dist")
	manifest, err := runBuild(runOptions{
		ConfigPath: filepath.Join(dir, "sources.yaml"),
		OutDir:     outDir,
		Version:    "2026.11.30-test",
		SkipSRS:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Dat.Geosite == nil || manifest.Dat.GeoIP == nil {
		t.Fatalf("missing dat entries: %+v", manifest.Dat)
	}
	if manifest.MMDB == nil || manifest.MMDB.Country == nil || manifest.MMDB.Country.Size == 0 {
		t.Fatalf("missing Country.mmdb entry: %+v", manifest.MMDB)
	}
	mmdbBytes, err := os.ReadFile(filepath.Join(outDir, "mmdb/Country.mmdb"))
	if err != nil || !strings.Contains(string(mmdbBytes), "\xab\xcd\xefMaxMind.com") {
		t.Fatalf("invalid Country.mmdb: len=%d err=%v", len(mmdbBytes), err)
	}
	db, err := maxminddb.OpenBytes(mmdbBytes)
	if err != nil {
		t.Fatalf("open Country.mmdb: %v", err)
	}
	defer db.Close()
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := db.Lookup(netip.MustParseAddr("1.0.0.1")).Decode(&rec); err != nil || rec.Country.ISOCode != "CN" {
		t.Fatalf("expected 1.0.0.1 -> CN, got %q err=%v", rec.Country.ISOCode, err)
	}
	rec.Country.ISOCode = ""
	if err := db.Lookup(netip.MustParseAddr("8.8.8.8")).Decode(&rec); err != nil || rec.Country.ISOCode != "" {
		t.Fatalf("expected 8.8.8.8 -> empty, got %q err=%v", rec.Country.ISOCode, err)
	}
	// Verify cn excluded openai.com and emitted domainset.
	cnList, err := os.ReadFile(filepath.Join(outDir, "shadowrocket/geosite/cn.list"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cnList), "openai.com") || strings.Contains(string(cnList), "r.bing.com") || !strings.Contains(string(cnList), "DOMAIN-SUFFIX,baidu.com") {
		t.Fatalf("unexpected cn.list:\n%s", cnList)
	}
	cnDS, err := os.ReadFile(filepath.Join(outDir, "shadowrocket/domainset/cn.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cnDS), ".baidu.com\n") {
		t.Fatalf("unexpected cn domainset:\n%s", cnDS)
	}
	cnIPList, err := os.ReadFile(filepath.Join(outDir, "shadowrocket/geoip/cn.list"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cnIPList), "IP-CIDR,1.0.0.0/23,no-resolve") {
		t.Fatalf("unexpected geoip cn.list:\n%s", cnIPList)
	}
	confBytes, err := os.ReadFile(filepath.Join(outDir, "shadowrocket/conf/shadowrocket.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(confBytes), "https://cdn.jsdelivr.net/gh/xiaoyonghaoe/geo-rules@release/shadowrocket/domainset/cn.txt") {
		t.Fatalf("unexpected shadowrocket.conf:\n%s", confBytes)
	}
	// Verify manifest.json is valid JSON.
	rawMF, err := os.ReadFile(filepath.Join(outDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed Manifest
	if err := json.Unmarshal(rawMF, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Rules.Geosite) != 2 || len(parsed.Rules.GeoIP) != 1 || len(parsed.ShadowrocketConfs) != 1 {
		t.Fatalf("manifest counts mismatch: %+v", parsed)
	}
	if parsed.ContentSHA256 == "" {
		t.Fatalf("expected non-empty content_sha256")
	}

	// Rebuilding with a different version/ref/rule-base-url must yield the exact same content_sha256.
	outDir2 := filepath.Join(dir, "dist2")
	mf2, err := runBuild(runOptions{
		ConfigPath:  filepath.Join(dir, "sources.yaml"),
		OutDir:      outDir2,
		Version:     "2026.12.02-9999",
		Ref:         "r-2026.12.02-9999",
		RuleBaseURL: "https://cdn.jsdelivr.net/gh/xiaoyonghaoe/geo-rules@r-2026.12.02-9999",
		SkipSRS:     true,
	})
	if err != nil {
		t.Fatalf("runBuild 2 failed: %v", err)
	}
	if mf2.ContentSHA256 != parsed.ContentSHA256 {
		t.Fatalf("content_sha256 must ignore version/ref/timestamp: got %s want %s", mf2.ContentSHA256, parsed.ContentSHA256)
	}

	// Changing an upstream rule file must change content_sha256.
	mustWrite("custom/cn.txt", "domain:baidu.com\ndomain:qq.com\ndomain:openai.com\ndomain:r.bing.com\nregexp:^ignore.*$\n")
	outDir3 := filepath.Join(dir, "dist3")
	mf3, err := runBuild(runOptions{
		ConfigPath: filepath.Join(dir, "sources.yaml"),
		OutDir:     outDir3,
		Version:    "2026.12.02-9999",
		SkipSRS:    true,
	})
	if err != nil {
		t.Fatalf("runBuild 3 failed: %v", err)
	}
	if mf3.ContentSHA256 == parsed.ContentSHA256 {
		t.Fatalf("expected content_sha256 to change when upstream rule changes")
	}

	// Changing the Shadowrocket template must also change content_sha256.
	mustWrite("templates/sr.conf.tmpl", "# {{VERSION}} updated\nDOMAIN-SET,{{BASE_URL}}/shadowrocket/domainset/cn.txt,DIRECT\nRULE-SET,{{BASE_URL}}/shadowrocket/geoip/cn.list,DIRECT\n")
	outDir4 := filepath.Join(dir, "dist4")
	mf4, err := runBuild(runOptions{
		ConfigPath: filepath.Join(dir, "sources.yaml"),
		OutDir:     outDir4,
		Version:    "2026.12.02-9999",
		SkipSRS:    true,
	})
	if err != nil {
		t.Fatalf("runBuild 4 failed: %v", err)
	}
	if mf4.ContentSHA256 == mf3.ContentSHA256 {
		t.Fatalf("expected content_sha256 to change when template changes")
	}
}

func TestDLCDatDecodeAndAttrFilter(t *testing.T) {
	// Build a synthetic dlc.dat with attributes and all 4 domain types.
	encodeAttr := func(key string) []byte {
		var b []byte
		b = appendStringField(b, 1, key)
		b = appendVarintField(b, 2, 1)
		return b
	}
	encodeDomWithAttrs := func(typ uint64, val string, attrs ...string) []byte {
		b := encodeXrayDomain(typ, val)
		for _, a := range attrs {
			b = appendBytesField(b, 3, encodeAttr(a))
		}
		return b
	}
	var site []byte
	site = appendStringField(site, 1, "APPLE")
	site = appendBytesField(site, 2, encodeDomWithAttrs(xrayDomainRootDomain, "apple.com", "cn"))
	site = appendBytesField(site, 2, encodeDomWithAttrs(xrayDomainFull, "tv.apple.com", "!cn"))
	site = appendBytesField(site, 2, encodeDomWithAttrs(xrayDomainPlain, "apple-kw"))
	site = appendBytesField(site, 2, encodeDomWithAttrs(xrayDomainRegex, "^apple-[0-9]+\\.com$"))
	var list []byte
	list = appendBytesField(list, 1, site)

	sites, err := decodeDLCDat(list)
	if err != nil {
		t.Fatalf("decodeDLCDat failed: %v", err)
	}
	irAll := newRuleSetIR()
	if err := applyDLCDatTag(sites, "apple", "", irAll); err != nil {
		t.Fatalf("applyDLCDatTag failed: %v", err)
	}
	finalAll := irAll.Finalize("geosite", true)
	if len(finalAll.Suffix) != 1 || finalAll.Suffix[0] != "apple.com" || len(finalAll.Keyword) != 1 || finalAll.DroppedRegex != 1 {
		t.Fatalf("unexpected finalAll: %+v", finalAll)
	}

	irCN := newRuleSetIR()
	if err := applyDLCDatTag(sites, "apple", "cn", irCN); err != nil {
		t.Fatalf("applyDLCDatTag cn failed: %v", err)
	}
	finalCN := irCN.Finalize("geosite", true)
	if len(finalCN.Suffix) != 1 || finalCN.Suffix[0] != "apple.com" || len(finalCN.Full) != 0 {
		t.Fatalf("unexpected finalCN: %+v", finalCN)
	}

	if err := applyDLCDatTag(sites, "nonexistent", "", newRuleSetIR()); err == nil {
		t.Fatalf("expected error for missing dlc tag")
	}
}

func TestRepoSourcesYAMLValid(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "sources.yaml")
	cfg, err := loadBuildConfig(cfgPath)
	if err != nil {
		t.Fatalf("sources.yaml invalid: %v", err)
	}
	if cfg.Repo != "xiaoyonghaoe/geo-rules" || cfg.Branch != "release" || !cfg.StrictParity {
		t.Fatalf("unexpected header: %+v", cfg)
	}
	if len(cfg.Geosite) < 15 || len(cfg.GeoIP) < 4 || len(cfg.ShadowrocketConfs) != 1 {
		t.Fatalf("unexpected counts: geosite=%d geoip=%d confs=%d", len(cfg.Geosite), len(cfg.GeoIP), len(cfg.ShadowrocketConfs))
	}
}

