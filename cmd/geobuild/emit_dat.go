package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// Pure-Go wire encoder for standard V2Ray/Xray GeoSiteList and GeoIPList protobufs:
//
//	message Domain {
//	  enum Type { Plain = 0; Regex = 1; RootDomain = 2; Full = 3; }
//	  Type type = 1;
//	  string value = 2;
//	}
//	message GeoSite { string country_code = 1; repeated Domain domain = 2; }
//	message GeoSiteList { repeated GeoSite entry = 1; }
//
//	message CIDR { bytes ip = 1; uint32 prefix = 2; }
//	message GeoIP { string country_code = 1; repeated CIDR cidr = 2; }
//	message GeoIPList { repeated GeoIP entry = 1; }

const (
	wireVarint = 0
	wireBytes  = 2

	xrayDomainPlain      uint64 = 0
	xrayDomainRegex      uint64 = 1
	xrayDomainRootDomain uint64 = 2
	xrayDomainFull       uint64 = 3
)

func appendTag(b []byte, field uint32, wire uint32) []byte {
	return binary.AppendUvarint(b, uint64(field<<3|wire))
}

func appendVarintField(b []byte, field uint32, val uint64) []byte {
	if val == 0 {
		return b
	}
	b = appendTag(b, field, wireVarint)
	return binary.AppendUvarint(b, val)
}

func appendBytesField(b []byte, field uint32, data []byte) []byte {
	if len(data) == 0 {
		return b
	}
	b = appendTag(b, field, wireBytes)
	b = binary.AppendUvarint(b, uint64(len(data)))
	return append(b, data...)
}

func appendStringField(b []byte, field uint32, s string) []byte {
	if s == "" {
		return b
	}
	b = appendTag(b, field, wireBytes)
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

func encodeXrayDomain(typ uint64, val string) []byte {
	var b []byte
	b = appendVarintField(b, 1, typ)
	b = appendStringField(b, 2, val)
	return b
}

func encodeGeositeDat(entries []namedFinalRule) []byte {
	var list []byte
	for _, item := range entries {
		var site []byte
		site = appendStringField(site, 1, strings.ToUpper(item.Code))
		for _, d := range item.Final.Full {
			site = appendBytesField(site, 2, encodeXrayDomain(xrayDomainFull, d))
		}
		for _, d := range item.Final.Suffix {
			site = appendBytesField(site, 2, encodeXrayDomain(xrayDomainRootDomain, d))
		}
		for _, kw := range item.Final.Keyword {
			site = appendBytesField(site, 2, encodeXrayDomain(xrayDomainPlain, kw))
		}
		for _, re := range item.Final.Regex {
			site = appendBytesField(site, 2, encodeXrayDomain(xrayDomainRegex, re))
		}
		list = appendBytesField(list, 1, site)
	}
	return list
}

func encodeXrayCIDR(p netip.Prefix) []byte {
	p = p.Masked()
	var b []byte
	b = appendBytesField(b, 1, p.Addr().AsSlice())
	b = appendVarintField(b, 2, uint64(p.Bits()))
	return b
}

func encodeGeoIPDat(entries []namedFinalRule) []byte {
	var list []byte
	for _, item := range entries {
		var geo []byte
		geo = appendStringField(geo, 1, strings.ToUpper(item.Code))
		for _, p := range item.Final.CIDRs {
			geo = appendBytesField(geo, 2, encodeXrayCIDR(p))
		}
		list = appendBytesField(list, 1, geo)
	}
	return list
}

type namedFinalRule struct {
	Spec  RuleSpec
	Code  string
	Final FinalRuleSet
}
