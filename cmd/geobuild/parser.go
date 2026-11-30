package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"math/big"
	"net/netip"
	"sort"
	"strings"
)

// RuleSetIR is the canonical deduplicated intermediate representation shared
// identically across .srs, .dat, and Shadowrocket outputs.
type RuleSetIR struct {
	Full         map[string]struct{}
	Suffix       map[string]struct{}
	Keyword      map[string]struct{}
	Regex        map[string]struct{}
	CIDRs        map[netip.Prefix]struct{}
	DroppedRegex int
}

func newRuleSetIR() *RuleSetIR {
	return &RuleSetIR{
		Full:    make(map[string]struct{}),
		Suffix:  make(map[string]struct{}),
		Keyword: make(map[string]struct{}),
		Regex:   make(map[string]struct{}),
		CIDRs:   make(map[netip.Prefix]struct{}),
	}
}

func (r *RuleSetIR) Merge(other *RuleSetIR) {
	if other == nil {
		return
	}
	for k := range other.Full {
		r.Full[k] = struct{}{}
	}
	for k := range other.Suffix {
		r.Suffix[k] = struct{}{}
	}
	for k := range other.Keyword {
		r.Keyword[k] = struct{}{}
	}
	for k := range other.Regex {
		r.Regex[k] = struct{}{}
	}
	for k := range other.CIDRs {
		r.CIDRs[k] = struct{}{}
	}
	r.DroppedRegex += other.DroppedRegex
}

// Subtract removes matching entries from r so excluded rules never collide with this rule.
func (r *RuleSetIR) Subtract(excl *RuleSetIR) {
	if excl == nil {
		return
	}
	for k := range excl.Full {
		delete(r.Full, k)
		delete(r.Suffix, k)
	}
	for k := range excl.Suffix {
		delete(r.Suffix, k)
		delete(r.Full, k)
	}
	// Also remove any domain in r.Full / r.Suffix covered by an excluded suffix.
	if len(excl.Suffix) > 0 {
		for d := range r.Full {
			if coveredBySuffix(d, excl.Suffix, true) {
				delete(r.Full, d)
			}
		}
		for d := range r.Suffix {
			if coveredBySuffix(d, excl.Suffix, true) {
				delete(r.Suffix, d)
			}
		}
	}
	for k := range excl.Keyword {
		delete(r.Keyword, k)
	}
	for k := range excl.Regex {
		delete(r.Regex, k)
	}
	for p := range excl.CIDRs {
		delete(r.CIDRs, p)
	}
}

func (r *RuleSetIR) Finalize(kind string, strictParity bool) FinalRuleSet {
	if strictParity && len(r.Regex) > 0 {
		r.DroppedRegex += len(r.Regex)
		clear(r.Regex)
	}
	out := FinalRuleSet{
		DroppedRegex: r.DroppedRegex,
	}
	if kind == "geosite" {
		// Prune redundant suffixes covered by a shorter parent suffix.
		prunedSuffix := make(map[string]struct{}, len(r.Suffix))
		for d := range r.Suffix {
			if !coveredBySuffix(d, r.Suffix, false) {
				prunedSuffix[d] = struct{}{}
			}
		}
		// Prune exact domains already covered by a suffix.
		prunedFull := make([]string, 0, len(r.Full))
		for d := range r.Full {
			if !coveredBySuffix(d, prunedSuffix, true) {
				prunedFull = append(prunedFull, d)
			}
		}
		suffixes := make([]string, 0, len(prunedSuffix))
		for d := range prunedSuffix {
			suffixes = append(suffixes, d)
		}
		keywords := make([]string, 0, len(r.Keyword))
		for k := range r.Keyword {
			keywords = append(keywords, k)
		}
		regexes := make([]string, 0, len(r.Regex))
		for re := range r.Regex {
			regexes = append(regexes, re)
		}
		sort.Strings(prunedFull)
		sort.Strings(suffixes)
		sort.Strings(keywords)
		sort.Strings(regexes)
		out.Full = prunedFull
		out.Suffix = suffixes
		out.Keyword = keywords
		out.Regex = regexes
	} else {
		// geoip: aggregate adjacent and overlapping IPv4 and IPv6 CIDRs.
		raw := make([]netip.Prefix, 0, len(r.CIDRs))
		for p := range r.CIDRs {
			raw = append(raw, p.Masked())
		}
		out.CIDRs = aggregatePrefixes(raw)
	}
	return out
}

type FinalRuleSet struct {
	Full         []string
	Suffix       []string
	Keyword      []string
	Regex        []string
	CIDRs        []netip.Prefix
	DroppedRegex int
}

func (f FinalRuleSet) Count() int {
	return len(f.Full) + len(f.Suffix) + len(f.Keyword) + len(f.Regex) + len(f.CIDRs)
}

func (f FinalRuleSet) ShadowrocketCount() int {
	return len(f.Full) + len(f.Suffix) + len(f.Keyword) + len(f.CIDRs)
}

func (f FinalRuleSet) PureDomainCount() int {
	return len(f.Full) + len(f.Suffix)
}

func coveredBySuffix(domain string, suffixes map[string]struct{}, includeExact bool) bool {
	if includeExact {
		if _, ok := suffixes[domain]; ok {
			return true
		}
	}
	idx := 0
	for {
		dot := strings.IndexByte(domain[idx:], '.')
		if dot < 0 {
			return false
		}
		idx += dot + 1
		if _, ok := suffixes[domain[idx:]]; ok {
			return true
		}
	}
}

func normalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "+.")
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if d == "" || strings.ContainsAny(d, " \t/\\*?@:,") {
		return ""
	}
	return d
}

func parseSourceContent(kind, format, attrFilter string, data []byte, dst *RuleSetIR) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "auto"
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		// Strip inline comments.
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		// Strip YAML list bullet "- " and quotes for Clash payload files.
		if strings.HasPrefix(line, "- ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "- "))
			line = strings.Trim(line, `"'`)
		}
		if line == "payload:" {
			continue
		}

		if kind == "geoip" {
			parseGeoIPLine(line, dst)
			continue
		}
		parseGeositeLine(line, format, attrFilter, dst)
	}
}

func parseGeoIPLine(line string, dst *RuleSetIR) {
	upper := strings.ToUpper(line)
	if strings.HasPrefix(upper, "IP-CIDR,") || strings.HasPrefix(upper, "IP-CIDR6,") {
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			return
		}
		line = strings.TrimSpace(parts[1])
	} else if strings.Contains(line, ",") {
		// Non-CIDR rule line inside a mixed Surge/Shadowrocket list (e.g. DOMAIN, IP-ASN, PROCESS-NAME).
		return
	}
	if p, err := netip.ParsePrefix(line); err == nil {
		dst.CIDRs[p.Masked()] = struct{}{}
		return
	}
	if addr, err := netip.ParseAddr(line); err == nil {
		addr = addr.Unmap()
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		dst.CIDRs[netip.PrefixFrom(addr, bits)] = struct{}{}
	}
}

func parseGeositeLine(line, format, attrFilter string, dst *RuleSetIR) {
	// 1) Surge / Shadowrocket RULE-SET format: TYPE,VALUE[,...]
	if strings.Contains(line, ",") {
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			return
		}
		typ := strings.ToUpper(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch typ {
		case "DOMAIN":
			if d := normalizeDomain(val); d != "" {
				dst.Full[d] = struct{}{}
			}
		case "DOMAIN-SUFFIX":
			if d := normalizeDomain(val); d != "" {
				dst.Suffix[d] = struct{}{}
			}
		case "DOMAIN-KEYWORD":
			kw := strings.ToLower(strings.TrimSpace(val))
			if kw != "" {
				dst.Keyword[kw] = struct{}{}
			}
		case "DOMAIN-REGEX":
			if val != "" {
				dst.Regex[val] = struct{}{}
			}
		}
		return
	}

	// 2) Handle optional @attr tags (v2fly domain-list-community style).
	var attrs []string
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return
	}
	token := fields[0]
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "@") {
			attrs = append(attrs, strings.ToLower(strings.TrimPrefix(f, "@")))
		}
	}
	if attrFilter != "" && !matchesAttrFilter(attrs, attrFilter) {
		return
	}

	// 3) v2fly / Loyalsoldier explicit prefixes.
	lower := strings.ToLower(token)
	switch {
	case strings.HasPrefix(lower, "full:"):
		if d := normalizeDomain(token[5:]); d != "" {
			dst.Full[d] = struct{}{}
		}
	case strings.HasPrefix(lower, "domain:"):
		if d := normalizeDomain(token[7:]); d != "" {
			dst.Suffix[d] = struct{}{}
		}
	case strings.HasPrefix(lower, "keyword:"):
		if kw := strings.ToLower(strings.TrimSpace(token[8:])); kw != "" {
			dst.Keyword[kw] = struct{}{}
		}
	case strings.HasPrefix(lower, "regexp:"):
		if re := strings.TrimSpace(token[7:]); re != "" {
			dst.Regex[re] = struct{}{}
		}
	case strings.HasPrefix(lower, "include:"):
		// Cross-file includes are declared explicitly in sources.yaml.
		return
	case strings.HasPrefix(token, "+.") || strings.HasPrefix(token, "."):
		if d := normalizeDomain(token); d != "" {
			dst.Suffix[d] = struct{}{}
		}
	default:
		// Bare domain line:
		// - In "domainset" format, bare domain means exact match (DOMAIN);
		// - In "domain-list" / "auto" (Loyalsoldier/v2fly), bare domain means suffix match (DOMAIN-SUFFIX).
		d := normalizeDomain(token)
		if d == "" {
			return
		}
		if format == "domainset" {
			dst.Full[d] = struct{}{}
		} else {
			dst.Suffix[d] = struct{}{}
		}
	}
}

func matchesAttrFilter(attrs []string, filter string) bool {
	filter = strings.ToLower(strings.TrimSpace(filter))
	neg := strings.HasPrefix(filter, "!")
	want := strings.TrimPrefix(filter, "!")
	has := false
	for _, a := range attrs {
		if a == want {
			has = true
			break
		}
	}
	if neg {
		return !has
	}
	return has
}

// aggregatePrefixes merges overlapping and adjacent IPv4 and IPv6 prefixes
// into a minimal canonical sorted slice.
func aggregatePrefixes(in []netip.Prefix) []netip.Prefix {
	var v4, v6 []netip.Prefix
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else if p.Addr().Is6() {
			v6 = append(v6, p)
		}
	}
	out := make([]netip.Prefix, 0, len(v4)+len(v6))
	out = append(out, aggregateV4(v4)...)
	out = append(out, aggregateV6(v6)...)
	return out
}

type range4 struct{ start, end uint32 }

func aggregateV4(list []netip.Prefix) []netip.Prefix {
	if len(list) == 0 {
		return nil
	}
	ranges := make([]range4, 0, len(list))
	for _, p := range list {
		a := p.Addr().As4()
		start := binary.BigEndian.Uint32(a[:])
		bits := p.Bits()
		var mask uint32
		if bits == 0 {
			mask = 0
		} else {
			mask = ^uint32(0) << (32 - bits)
		}
		start &= mask
		end := start | ^mask
		ranges = append(ranges, range4{start: start, end: end})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})
	merged := ranges[:0]
	for _, r := range ranges {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if uint64(r.start) <= uint64(last.end)+1 {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	var out []netip.Prefix
	for _, r := range merged {
		cur := uint64(r.start)
		end := uint64(r.end)
		for cur <= end {
			maxStep := uint64(1)
			bits := 32
			for bits > 0 {
				nextStep := maxStep << 1
				if cur%nextStep != 0 || cur+nextStep-1 > end {
					break
				}
				maxStep = nextStep
				bits--
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(cur))
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), bits))
			cur += maxStep
		}
	}
	return out
}

type range6 struct{ start, end *big.Int }

var (
	bigOne = big.NewInt(1)
	max128 = new(big.Int).Sub(new(big.Int).Lsh(bigOne, 128), bigOne)
)

func aggregateV6(list []netip.Prefix) []netip.Prefix {
	if len(list) == 0 {
		return nil
	}
	ranges := make([]range6, 0, len(list))
	for _, p := range list {
		a := p.Addr().As16()
		start := new(big.Int).SetBytes(a[:])
		hostBits := uint(128 - p.Bits())
		size := new(big.Int).Lsh(bigOne, hostBits)
		end := new(big.Int).Add(start, new(big.Int).Sub(size, bigOne))
		ranges = append(ranges, range6{start: start, end: end})
	}
	sort.Slice(ranges, func(i, j int) bool {
		c := ranges[i].start.Cmp(ranges[j].start)
		if c != 0 {
			return c < 0
		}
		return ranges[i].end.Cmp(ranges[j].end) < 0
	})
	merged := ranges[:0]
	for _, r := range ranges {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		lastPlusOne := new(big.Int).Add(last.end, bigOne)
		if r.start.Cmp(lastPlusOne) <= 0 {
			if r.end.Cmp(last.end) > 0 {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	var out []netip.Prefix
	for _, r := range merged {
		cur := new(big.Int).Set(r.start)
		for cur.Cmp(r.end) <= 0 {
			bits := 128
			for bits > 0 {
				hostBits := uint(128 - (bits - 1))
				// Check alignment: lowest hostBits must all be zero.
				mask := new(big.Int).Sub(new(big.Int).Lsh(bigOne, hostBits), bigOne)
				if new(big.Int).And(cur, mask).Sign() != 0 {
					break
				}
				candEnd := new(big.Int).Add(cur, mask)
				if candEnd.Cmp(r.end) > 0 {
					break
				}
				bits--
			}
			var b [16]byte
			cur.FillBytes(b[:])
			out = append(out, netip.PrefixFrom(netip.AddrFrom16(b), bits))
			step := new(big.Int).Lsh(bigOne, uint(128-bits))
			cur.Add(cur, step)
			if cur.Cmp(max128) > 0 {
				break
			}
		}
	}
	return out
}
