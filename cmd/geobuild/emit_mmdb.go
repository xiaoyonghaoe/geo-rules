package main

import (
	"bytes"
	"fmt"
	"net"
	"strings"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// encodeCountryMMDB compiles the canonical geoip rule-sets into a standard
// MaxMind GeoLite2-Country MMDB usable by Shadowrocket (设置 -> GeoLite2 数据库)
// and Clash/Mihomo, sharing the exact same IP CIDRs as geoip.dat and geoip/*.srs.
func encodeCountryMMDB(entries []namedFinalRule) ([]byte, error) {
	writer, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            "GeoLite2-Country",
		RecordSize:              24,
		IPVersion:               6,
		IncludeReservedNetworks: true,
		Description: map[string]string{
			"en": "geo-rules unified Country MMDB (same-source as geoip.dat and geoip/*.srs)",
		},
	})
	if err != nil {
		return nil, fmt.Errorf("init mmdb writer: %w", err)
	}

	// Insert PRIVATE first, then country codes (e.g. CN) so country codes remain authoritative.
	ordered := make([]namedFinalRule, 0, len(entries))
	for _, item := range entries {
		if strings.EqualFold(item.Code, "private") {
			ordered = append(ordered, item)
		}
	}
	for _, item := range entries {
		code := strings.ToLower(strings.TrimSpace(item.Code))
		if len(code) == 2 && code[0] >= 'a' && code[0] <= 'z' && code[1] >= 'a' && code[1] <= 'z' {
			ordered = append(ordered, item)
		}
	}

	for _, item := range ordered {
		iso := strings.ToUpper(strings.TrimSpace(item.Code))
		record := mmdbtype.Map{
			mmdbtype.String("country"): mmdbtype.Map{
				mmdbtype.String("iso_code"): mmdbtype.String(iso),
				mmdbtype.String("names"): mmdbtype.Map{
					mmdbtype.String("en"): mmdbtype.String(iso),
				},
			},
		}
		for _, p := range item.Final.CIDRs {
			p = p.Masked()
			addr := p.Addr()
			var ip net.IP
			var mask net.IPMask
			if addr.Is4() {
				b := addr.As4()
				ip = net.IP(b[:])
				mask = net.CIDRMask(p.Bits(), 32)
			} else {
				b := addr.As16()
				ip = net.IP(b[:])
				mask = net.CIDRMask(p.Bits(), 128)
			}
			ipNet := &net.IPNet{IP: ip, Mask: mask}
			if err := writer.Insert(ipNet, record); err != nil {
				return nil, fmt.Errorf("mmdb insert %s (%s): %w", p.String(), iso, err)
			}
		}
	}

	var buf bytes.Buffer
	if _, err := writer.WriteTo(&buf); err != nil {
		return nil, fmt.Errorf("write mmdb: %w", err)
	}
	return buf.Bytes(), nil
}
