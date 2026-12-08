package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// dlcDomain represents a single Domain entry decoded from a V2Ray/v2fly dlc.dat (GeoSiteList) protobuf.
type dlcDomain struct {
	Type  uint64 // 0=Plain(keyword), 1=Regex, 2=RootDomain(suffix), 3=Full
	Value string
	Attrs []string
}

// decodeDLCDat parses a standard v2fly domain-list-community dlc.dat (GeoSiteList protobuf)
// into a map keyed by lowercase country_code.
func decodeDLCDat(data []byte) (map[string][]dlcDomain, error) {
	sites := make(map[string][]dlcDomain, 1600)
	i := 0
	for i < len(data) {
		tag, n := binary.Uvarint(data[i:])
		if n <= 0 {
			return nil, fmt.Errorf("dlc.dat: invalid varint tag at offset %d", i)
		}
		i += n
		fieldNum := tag >> 3
		wireType := tag & 7
		switch wireType {
		case 0: // varint
			_, vn := binary.Uvarint(data[i:])
			if vn <= 0 {
				return nil, fmt.Errorf("dlc.dat: invalid varint value at offset %d", i)
			}
			i += vn
		case 1: // 64-bit
			if i+8 > len(data) {
				return nil, fmt.Errorf("dlc.dat: truncated 64-bit field at offset %d", i)
			}
			i += 8
		case 2: // length-delimited
			l, ln := binary.Uvarint(data[i:])
			if ln <= 0 || i+ln+int(l) > len(data) {
				return nil, fmt.Errorf("dlc.dat: invalid length at offset %d", i)
			}
			i += ln
			sub := data[i : i+int(l)]
			i += int(l)
			if fieldNum == 1 {
				code, doms, err := decodeDLCGeoSite(sub)
				if err != nil {
					return nil, err
				}
				if code != "" {
					key := strings.ToLower(strings.TrimSpace(code))
					sites[key] = append(sites[key], doms...)
				}
			}
		case 5: // 32-bit
			if i+4 > len(data) {
				return nil, fmt.Errorf("dlc.dat: truncated 32-bit field at offset %d", i)
			}
			i += 4
		default:
			return nil, fmt.Errorf("dlc.dat: unsupported wire type %d at offset %d", wireType, i)
		}
	}
	return sites, nil
}

func decodeDLCGeoSite(buf []byte) (string, []dlcDomain, error) {
	var code string
	var doms []dlcDomain
	i := 0
	for i < len(buf) {
		tag, n := binary.Uvarint(buf[i:])
		if n <= 0 {
			return "", nil, fmt.Errorf("dlc.dat geosite: invalid tag at %d", i)
		}
		i += n
		fieldNum := tag >> 3
		wireType := tag & 7
		switch wireType {
		case 0:
			_, vn := binary.Uvarint(buf[i:])
			if vn <= 0 {
				return "", nil, fmt.Errorf("dlc.dat geosite: invalid varint at %d", i)
			}
			i += vn
		case 1:
			if i+8 > len(buf) {
				return "", nil, fmt.Errorf("dlc.dat geosite: truncated 64-bit at %d", i)
			}
			i += 8
		case 2:
			l, ln := binary.Uvarint(buf[i:])
			if ln <= 0 || i+ln+int(l) > len(buf) {
				return "", nil, fmt.Errorf("dlc.dat geosite: invalid length at %d", i)
			}
			i += ln
			sub := buf[i : i+int(l)]
			i += int(l)
			if fieldNum == 1 {
				code = string(sub)
			} else if fieldNum == 2 {
				d, err := decodeDLCDomain(sub)
				if err != nil {
					return "", nil, err
				}
				doms = append(doms, d)
			}
		case 5:
			if i+4 > len(buf) {
				return "", nil, fmt.Errorf("dlc.dat geosite: truncated 32-bit at %d", i)
			}
			i += 4
		default:
			return "", nil, fmt.Errorf("dlc.dat geosite: unsupported wire type %d", wireType)
		}
	}
	return code, doms, nil
}

func decodeDLCDomain(buf []byte) (dlcDomain, error) {
	var d dlcDomain
	i := 0
	for i < len(buf) {
		tag, n := binary.Uvarint(buf[i:])
		if n <= 0 {
			return d, fmt.Errorf("dlc.dat domain: invalid tag at %d", i)
		}
		i += n
		fieldNum := tag >> 3
		wireType := tag & 7
		switch wireType {
		case 0:
			v, vn := binary.Uvarint(buf[i:])
			if vn <= 0 {
				return d, fmt.Errorf("dlc.dat domain: invalid varint at %d", i)
			}
			i += vn
			if fieldNum == 1 {
				d.Type = v
			}
		case 1:
			if i+8 > len(buf) {
				return d, fmt.Errorf("dlc.dat domain: truncated 64-bit at %d", i)
			}
			i += 8
		case 2:
			l, ln := binary.Uvarint(buf[i:])
			if ln <= 0 || i+ln+int(l) > len(buf) {
				return d, fmt.Errorf("dlc.dat domain: invalid length at %d", i)
			}
			i += ln
			sub := buf[i : i+int(l)]
			i += int(l)
			if fieldNum == 2 {
				d.Value = string(sub)
			} else if fieldNum == 3 {
				if key := decodeDLCAttrKey(sub); key != "" {
					d.Attrs = append(d.Attrs, strings.ToLower(key))
				}
			}
		case 5:
			if i+4 > len(buf) {
				return d, fmt.Errorf("dlc.dat domain: truncated 32-bit at %d", i)
			}
			i += 4
		default:
			return d, fmt.Errorf("dlc.dat domain: unsupported wire type %d", wireType)
		}
	}
	return d, nil
}

func decodeDLCAttrKey(buf []byte) string {
	i := 0
	for i < len(buf) {
		tag, n := binary.Uvarint(buf[i:])
		if n <= 0 {
			return ""
		}
		i += n
		fieldNum := tag >> 3
		wireType := tag & 7
		switch wireType {
		case 0:
			_, vn := binary.Uvarint(buf[i:])
			if vn <= 0 {
				return ""
			}
			i += vn
		case 1:
			if i+8 > len(buf) {
				return ""
			}
			i += 8
		case 2:
			l, ln := binary.Uvarint(buf[i:])
			if ln <= 0 || i+ln+int(l) > len(buf) {
				return ""
			}
			i += ln
			sub := buf[i : i+int(l)]
			i += int(l)
			if fieldNum == 1 {
				return string(sub)
			}
		case 5:
			if i+4 > len(buf) {
				return ""
			}
			i += 4
		default:
			return ""
		}
	}
	return ""
}

func applyDLCDatTag(sites map[string][]dlcDomain, tag, attrFilter string, dst *RuleSetIR) error {
	key := strings.ToLower(strings.TrimSpace(tag))
	if key == "" {
		return fmt.Errorf("dlc-dat source requires non-empty tag")
	}
	doms, ok := sites[key]
	if !ok {
		return fmt.Errorf("dlc.dat: category %q not found", tag)
	}
	for _, d := range doms {
		if attrFilter != "" && !matchesAttrFilter(d.Attrs, attrFilter) {
			continue
		}
		switch d.Type {
		case xrayDomainPlain:
			if kw := strings.ToLower(strings.TrimSpace(d.Value)); kw != "" {
				dst.Keyword[kw] = struct{}{}
			}
		case xrayDomainRegex:
			if re := strings.TrimSpace(d.Value); re != "" {
				dst.Regex[re] = struct{}{}
			}
		case xrayDomainRootDomain:
			if norm := normalizeDomain(d.Value); norm != "" {
				dst.Suffix[norm] = struct{}{}
			}
		case xrayDomainFull:
			if norm := normalizeDomain(d.Value); norm != "" {
				dst.Full[norm] = struct{}{}
			}
		}
	}
	return nil
}
