package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Manifest struct {
	SchemaVersion     int                `json:"schema_version"`
	Version           string             `json:"version"`
	Ref               string             `json:"ref,omitempty"`
	ContentSHA256     string             `json:"content_sha256,omitempty"`
	GeneratedAt       string             `json:"generated_at"`
	StrictParity      bool               `json:"strict_parity"`
	Dat               ManifestDat        `json:"dat"`
	MMDB              *ManifestMMDB      `json:"mmdb,omitempty"`
	Rules             ManifestRules      `json:"rules"`
	ShadowrocketConfs []ManifestConfFile `json:"shadowrocket_confs,omitempty"`
}

type ManifestMMDB struct {
	Country *ManifestFile `json:"country,omitempty"`
}

type ManifestDat struct {
	Geosite *ManifestFile `json:"geosite,omitempty"`
	GeoIP   *ManifestFile `json:"geoip,omitempty"`
}

type ManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

type ManifestConfFile struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

type ManifestRules struct {
	Geosite []ManifestRuleEntry `json:"geosite"`
	GeoIP   []ManifestRuleEntry `json:"geoip"`
}

type ManifestRuleEntry struct {
	Code         string                  `json:"code"`
	Label        string                  `json:"label"`
	Group        string                  `json:"group"`
	Count        int                     `json:"count"`
	InDat        bool                    `json:"in_dat"`
	SRS          *ManifestFile           `json:"srs,omitempty"`
	Shadowrocket *ManifestShadowrocket   `json:"shadowrocket,omitempty"`
}

type ManifestShadowrocket struct {
	ListPath        string `json:"list_path"`
	ListSHA256      string `json:"list_sha256"`
	ListSize        int    `json:"list_size"`
	ListCount       int    `json:"list_count"`
	DomainSetPath   string `json:"domainset_path,omitempty"`
	DomainSetSHA256 string `json:"domainset_sha256,omitempty"`
	DomainSetSize   int    `json:"domainset_size,omitempty"`
	DroppedRegex    int    `json:"dropped_regex"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeAsset(outDir, relPath string, data []byte) (*ManifestFile, error) {
	full := filepath.Join(outDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		return nil, err
	}
	return &ManifestFile{
		Path:   relPath,
		SHA256: sha256Hex(data),
		Size:   len(data),
	}, nil
}

type fetcher struct {
	client   *http.Client
	cache    map[string][]byte
	dlcCache map[string]map[string][]dlcDomain
	base     string
}

func newFetcher(baseDir string) *fetcher {
	return &fetcher{
		client:   &http.Client{Timeout: 60 * time.Second},
		cache:    make(map[string][]byte),
		dlcCache: make(map[string]map[string][]dlcDomain),
		base:     baseDir,
	}
}

func (f *fetcher) loadDLCDat(src SourceSpec, defaultURL string) (map[string][]dlcDomain, error) {
	key := strings.TrimSpace(src.File)
	if key == "" {
		key = strings.TrimSpace(src.URL)
		if key == "" {
			key = defaultURL
			src.URL = defaultURL
		}
	}
	if cached, ok := f.dlcCache[key]; ok {
		return cached, nil
	}
	raw, err := f.load(src)
	if err != nil {
		return nil, err
	}
	sites, err := decodeDLCDat(raw)
	if err != nil {
		return nil, err
	}
	f.dlcCache[key] = sites
	return sites, nil
}

func (f *fetcher) load(src SourceSpec) ([]byte, error) {
	if strings.TrimSpace(src.File) != "" {
		path := src.File
		if !filepath.IsAbs(path) {
			path = filepath.Join(f.base, path)
		}
		return os.ReadFile(path)
	}
	rawURL := strings.TrimSpace(src.URL)
	if rawURL == "" {
		return nil, fmt.Errorf("source requires url or file")
	}
	if cached, ok := f.cache[rawURL]; ok {
		return cached, nil
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
		}
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "geo-rules-geobuild/1.0")
		res, err := f.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if res.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("GET %s: HTTP %d", rawURL, res.StatusCode)
			continue
		}
		f.cache[rawURL] = body
		return body, nil
	}
	return nil, lastErr
}

func buildKindIRs(kind string, specs []RuleSpec, defaultDLCURL string, fetch *fetcher) (map[string]*RuleSetIR, error) {
	rawIR := make(map[string]*RuleSetIR, len(specs))
	specByCode := make(map[string]RuleSpec, len(specs))
	for _, spec := range specs {
		specByCode[spec.Code] = spec
		ir := newRuleSetIR()
		for _, src := range spec.Sources {
			if kind == "geosite" && (strings.EqualFold(strings.TrimSpace(src.Format), "dlc-dat") || strings.TrimSpace(src.Tag) != "") {
				sites, err := fetch.loadDLCDat(src, defaultDLCURL)
				if err != nil {
					return nil, fmt.Errorf("%s:%s load dlc.dat (%s%s): %w", kind, spec.Code, src.URL, src.File, err)
				}
				if err := applyDLCDatTag(sites, src.Tag, src.Attr, ir); err != nil {
					return nil, fmt.Errorf("%s:%s apply dlc tag %q: %w", kind, spec.Code, src.Tag, err)
				}
				continue
			}
			data, err := fetch.load(src)
			if err != nil {
				return nil, fmt.Errorf("%s:%s load source (%s%s): %w", kind, spec.Code, src.URL, src.File, err)
			}
			parseSourceContent(kind, src.Format, src.Attr, data, ir)
		}
		rawIR[spec.Code] = ir
	}

	resolved := make(map[string]*RuleSetIR, len(specs))
	visiting := make(map[string]bool, len(specs))
	var resolve func(code string) (*RuleSetIR, error)
	resolve = func(code string) (*RuleSetIR, error) {
		if existing, ok := resolved[code]; ok {
			return existing, nil
		}
		spec, ok := specByCode[code]
		if !ok {
			return nil, fmt.Errorf("%s: referenced unknown rule %q", kind, code)
		}
		if visiting[code] {
			return nil, fmt.Errorf("%s: cyclic include/exclude at %q", kind, code)
		}
		visiting[code] = true
		ir := newRuleSetIR()
		ir.Merge(rawIR[code])
		for _, inc := range spec.Include {
			incIR, err := resolve(inc)
			if err != nil {
				return nil, err
			}
			ir.Merge(incIR)
		}
		for _, excl := range spec.Exclude {
			exclIR, err := resolve(excl)
			if err != nil {
				return nil, err
			}
			ir.Subtract(exclIR)
		}
		visiting[code] = false
		resolved[code] = ir
		return ir, nil
	}
	for _, spec := range specs {
		if _, err := resolve(spec.Code); err != nil {
			return nil, err
		}
	}
	return resolved, nil
}

type runOptions struct {
	ConfigPath  string
	OutDir      string
	Version     string
	Ref         string
	RuleBaseURL string
	SingBoxBin  string
	SkipSRS     bool
}

func runBuild(opts runOptions) (*Manifest, error) {
	cfg, err := loadBuildConfig(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	baseDir := filepath.Dir(opts.ConfigPath)
	now := time.Now().UTC()
	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = now.Format("2006.01.02-1504")
	}
	generatedAt := now.Format(time.RFC3339)

	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return nil, err
	}
	fetch := newFetcher(baseDir)

	geositeIRs, err := buildKindIRs("geosite", cfg.Geosite, cfg.DLCDatURL, fetch)
	if err != nil {
		return nil, err
	}
	geoipIRs, err := buildKindIRs("geoip", cfg.GeoIP, cfg.DLCDatURL, fetch)
	if err != nil {
		return nil, err
	}

	manifest := &Manifest{
		SchemaVersion: 1,
		Version:       version,
		Ref:           strings.TrimSpace(opts.Ref),
		GeneratedAt:   generatedAt,
		StrictParity:  cfg.StrictParity,
		Rules: ManifestRules{
			Geosite: make([]ManifestRuleEntry, 0, len(cfg.Geosite)),
			GeoIP:   make([]ManifestRuleEntry, 0, len(cfg.GeoIP)),
		},
	}

	contentHasher := sha256.New()
	fmt.Fprintf(contentHasher, "schema=%d\nstrict=%v\nbase=%s\n", manifest.SchemaVersion, manifest.StrictParity, strings.TrimRight(cfg.ShadowrocketBase, "/"))

	var geositeFinals []namedFinalRule
	for _, spec := range cfg.Geosite {
		strict := cfg.StrictParity
		if spec.StrictParity != nil {
			strict = *spec.StrictParity
		}
		final := geositeIRs[spec.Code].Finalize("geosite", strict)
		geositeFinals = append(geositeFinals, namedFinalRule{Spec: spec, Code: spec.Code, Final: final})

		entry, err := emitRuleArtifacts("geosite", spec, final, version, opts)
		if err != nil {
			return nil, err
		}
		manifest.Rules.Geosite = append(manifest.Rules.Geosite, entry)
		hashRuleContent(contentHasher, "geosite", spec, final, entry)
	}

	var geoipFinals []namedFinalRule
	for _, spec := range cfg.GeoIP {
		strict := cfg.StrictParity
		if spec.StrictParity != nil {
			strict = *spec.StrictParity
		}
		final := geoipIRs[spec.Code].Finalize("geoip", strict)
		geoipFinals = append(geoipFinals, namedFinalRule{Spec: spec, Code: spec.Code, Final: final})

		entry, err := emitRuleArtifacts("geoip", spec, final, version, opts)
		if err != nil {
			return nil, err
		}
		manifest.Rules.GeoIP = append(manifest.Rules.GeoIP, entry)
		hashRuleContent(contentHasher, "geoip", spec, final, entry)
	}

	if len(geositeFinals) > 0 {
		datBytes := encodeGeositeDat(geositeFinals)
		mf, err := writeAsset(opts.OutDir, "dat/geosite.dat", datBytes)
		if err != nil {
			return nil, err
		}
		manifest.Dat.Geosite = mf
		fmt.Fprintf(contentHasher, "dat:geosite=%s\n", mf.SHA256)
	}
	if len(geoipFinals) > 0 {
		datBytes := encodeGeoIPDat(geoipFinals)
		mf, err := writeAsset(opts.OutDir, "dat/geoip.dat", datBytes)
		if err != nil {
			return nil, err
		}
		manifest.Dat.GeoIP = mf
		fmt.Fprintf(contentHasher, "dat:geoip=%s\n", mf.SHA256)

		mmdbBytes, err := encodeCountryMMDB(geoipFinals)
		if err != nil {
			return nil, err
		}
		mmdbMF, err := writeAsset(opts.OutDir, "mmdb/Country.mmdb", mmdbBytes)
		if err != nil {
			return nil, err
		}
		manifest.MMDB = &ManifestMMDB{Country: mmdbMF}
	}

	for _, confIn := range cfg.ShadowrocketConfs {
		tmplPath := confIn.Template
		if !filepath.IsAbs(tmplPath) {
			tmplPath = filepath.Join(baseDir, tmplPath)
		}
		rawTmpl, err := os.ReadFile(tmplPath)
		if err != nil {
			return nil, fmt.Errorf("read shadowrocket conf template %s: %w", tmplPath, err)
		}
		ruleBase := strings.TrimSpace(opts.RuleBaseURL)
		if ruleBase == "" {
			ruleBase = cfg.ShadowrocketBase
		}
		rendered := renderShadowrocketConf(string(rawTmpl), cfg.ShadowrocketBase, ruleBase, version, generatedAt)
		outName := strings.TrimLeft(filepath.ToSlash(strings.TrimSpace(confIn.Output)), "/")
		if outName == "" {
			outName = "shadowrocket.conf"
		}
		relPath := "shadowrocket/conf/" + outName
		mf, err := writeAsset(opts.OutDir, relPath, []byte(rendered))
		if err != nil {
			return nil, err
		}
		name := strings.TrimSpace(confIn.Name)
		if name == "" {
			name = outName
		}
		manifest.ShadowrocketConfs = append(manifest.ShadowrocketConfs, ManifestConfFile{
			Name:   name,
			Path:   mf.Path,
			SHA256: mf.SHA256,
			Size:   mf.Size,
		})
		fmt.Fprintf(contentHasher, "conf:%s:%s=%s\n", name, relPath, sha256Hex(rawTmpl))
	}

	manifest.ContentSHA256 = hex.EncodeToString(contentHasher.Sum(nil))

	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestJSON = append(manifestJSON, '\n')
	if err := os.WriteFile(filepath.Join(opts.OutDir, "manifest.json"), manifestJSON, 0o644); err != nil {
		return nil, err
	}
	return manifest, nil
}

func hashRuleContent(w io.Writer, kind string, spec RuleSpec, final FinalRuleSet, entry ManifestRuleEntry) {
	srsHash := ""
	if entry.SRS != nil {
		srsHash = entry.SRS.SHA256
	}
	listHash := sha256Hex(renderShadowrocketList(kind, spec.Code, "", final))
	dsHash := ""
	if kind == "geosite" {
		if ds, ok := renderShadowrocketDomainSet(spec.Code, "", final); ok {
			dsHash = sha256Hex(ds)
		}
	}
	fmt.Fprintf(w, "rule:%s:%s|label=%s|group=%s|srs=%s|list=%s|ds=%s\n",
		kind, spec.Code, spec.Label, spec.Group, srsHash, listHash, dsHash)
}

func emitRuleArtifacts(kind string, spec RuleSpec, final FinalRuleSet, version string, opts runOptions) (ManifestRuleEntry, error) {
	entry := ManifestRuleEntry{
		Code:  spec.Code,
		Label: spec.Label,
		Group: spec.Group,
		Count: final.Count(),
		InDat: true,
	}

	if !opts.SkipSRS {
		srsRel := fmt.Sprintf("srs/%s/%s.srs", kind, spec.Code)
		srsDest := filepath.Join(opts.OutDir, filepath.FromSlash(srsRel))
		srsBytes, err := compileSRS(opts.SingBoxBin, kind, final, srsDest)
		if err != nil {
			return entry, err
		}
		entry.SRS = &ManifestFile{
			Path:   srsRel,
			SHA256: sha256Hex(srsBytes),
			Size:   len(srsBytes),
		}
	}

	listRel := fmt.Sprintf("shadowrocket/%s/%s.list", kind, spec.Code)
	listBytes := renderShadowrocketList(kind, spec.Code, version, final)
	listMF, err := writeAsset(opts.OutDir, listRel, listBytes)
	if err != nil {
		return entry, err
	}
	sr := &ManifestShadowrocket{
		ListPath:     listMF.Path,
		ListSHA256:   listMF.SHA256,
		ListSize:     listMF.Size,
		ListCount:    final.ShadowrocketCount(),
		DroppedRegex: final.DroppedRegex,
	}
	if kind == "geosite" && (spec.DomainSet || (len(final.Keyword) == 0 && len(final.Regex) == 0 && final.PureDomainCount() > 0)) {
		if dsBytes, ok := renderShadowrocketDomainSet(spec.Code, version, final); ok {
			dsRel := fmt.Sprintf("shadowrocket/domainset/%s.txt", spec.Code)
			dsMF, err := writeAsset(opts.OutDir, dsRel, dsBytes)
			if err != nil {
				return entry, err
			}
			sr.DomainSetPath = dsMF.Path
			sr.DomainSetSHA256 = dsMF.SHA256
			sr.DomainSetSize = dsMF.Size
		}
	}
	entry.Shadowrocket = sr
	return entry, nil
}

func main() {
	var opts runOptions
	flag.StringVar(&opts.ConfigPath, "config", "sources.yaml", "path to sources.yaml")
	flag.StringVar(&opts.OutDir, "out", "dist", "output directory for compiled release artifacts")
	flag.StringVar(&opts.Version, "version", "", "release version string (defaults to UTC timestamp)")
	flag.StringVar(&opts.Ref, "ref", "", "optional immutable Git ref/tag for asset downloads (e.g. r-<version>)")
	flag.StringVar(&opts.RuleBaseURL, "rule-base-url", "", "optional immutable base URL for Shadowrocket RULE-SET/DOMAIN-SET entries (e.g. @r-<version> tag)")
	flag.StringVar(&opts.SingBoxBin, "sing-box", "sing-box", "path to sing-box binary for .srs compilation")
	flag.BoolVar(&opts.SkipSRS, "skip-srs", false, "skip compiling .srs (for tests without sing-box installed)")
	flag.Parse()

	manifest, err := runBuild(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "geobuild failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("geobuild succeeded: version=%s geosite=%d geoip=%d confs=%d out=%s\n",
		manifest.Version, len(manifest.Rules.Geosite), len(manifest.Rules.GeoIP), len(manifest.ShadowrocketConfs), opts.OutDir)
}
