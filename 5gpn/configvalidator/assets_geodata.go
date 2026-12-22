package configvalidator

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

// Decode the pinned GeoIPList/GeoSiteList protobuf byte format with the existing
// protowire library. Importing the generated router package also pulls runtime
// matcher/log/cache packages; no such dependency is needed for bounded syntax
// and entry availability. This is NOT matcher construction or MMDB support.
func geoDataEntries(ctx context.Context, raw []byte, kind string) (map[string]bool, error) {
	fail := errors.New("invalid or unsupported geodata snapshot")
	budget := MaxTreeNodes
	fields := func(b []byte, visit func(protowire.Number, protowire.Type, []byte, uint64) error) error {
		for len(b) > 0 {
			budget--
			if budget < 0 {
				return fail
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			number, typ, n := protowire.ConsumeTag(b)
			if n < 0 {
				return fail
			}
			b = b[n:]
			var value []byte
			var integer uint64
			switch typ {
			case protowire.BytesType:
				value, n = protowire.ConsumeBytes(b)
			case protowire.VarintType:
				integer, n = protowire.ConsumeVarint(b)
			default:
				return fail
			}
			if n < 0 {
				return fail
			}
			b = b[n:]
			if err := visit(number, typ, value, integer); err != nil {
				return err
			}
		}
		return nil
	}
	result := map[string]bool{}
	err := fields(raw, func(num protowire.Number, typ protowire.Type, b []byte, _ uint64) error {
		if num != 1 || typ != protowire.BytesType {
			return fail
		}
		name := ""
		count := 0
		seenName := false
		err := fields(b, func(num protowire.Number, typ protowire.Type, b []byte, integer uint64) error {
			switch num {
			case 1:
				if seenName || typ != protowire.BytesType || !utf8.Valid(b) || !nameOK(string(b)) {
					return fail
				}
				seenName = true
				name = strings.ToLower(string(b))
			case 2:
				if typ != protowire.BytesType {
					return fail
				}
				count++
				if kind == "geoip-dat" {
					var ip []byte
					var prefix uint64
					hasIP, hasPrefix := false, false
					if err := fields(b, func(num protowire.Number, typ protowire.Type, b []byte, i uint64) error {
						switch num {
						case 1:
							if hasIP || typ != protowire.BytesType {
								return fail
							}
							ip = b
							hasIP = true
						case 2:
							if hasPrefix || typ != protowire.VarintType {
								return fail
							}
							prefix = i
							hasPrefix = true
						default:
							return fail
						}
						return nil
					}); err != nil {
						return err
					}
					if !hasIP || (len(ip) != 4 && len(ip) != 16) || (hasPrefix && prefix > uint64(len(ip)*8)) {
						return fail
					}
				} else {
					var domain string
					var domainType uint64
					seenType, seenValue := false, false
					if err := fields(b, func(num protowire.Number, typ protowire.Type, b []byte, i uint64) error {
						switch num {
						case 1:
							if seenType || typ != protowire.VarintType {
								return fail
							}
							seenType = true
							domainType = i
						case 2:
							if seenValue || typ != protowire.BytesType || !utf8.Valid(b) {
								return fail
							}
							seenValue = true
							domain = string(b)
						case 3:
							return errors.New("geosite attribute evidence unsupported")
						default:
							return fail
						}
						return nil
					}); err != nil {
						return err
					}
					if domain == "" || len(domain) > MaxScalarBytes || (seenType && domainType > 3) {
						return fail
					}
					if domainType == 1 {
						if _, err := regexp.Compile(domain); err != nil {
							return fail
						}
					}
				}
			case 3:
				if kind != "geoip-dat" || typ != protowire.VarintType || integer > 1 {
					return fail
				}
			default:
				return fail
			}
			return nil
		})
		if err != nil {
			return err
		}
		if name == "" || count == 0 || result[name] {
			return fail
		}
		result[name] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(result) == 0 {
		return nil, fail
	}
	return result, nil
}
