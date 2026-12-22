package configvalidator

import (
	"context"
	"errors"
	"strings"

	"github.com/dlclark/regexp2"
	"github.com/metacubex/mihomo/common/structure"
	"gopkg.in/yaml.v3"
)

const MaxGroupRegexBytes = 16 << 10
const MaxGroupRegexParts = 128
const MaxGroupRegexTotalBytes = 64 << 10
const MaxGroupRegexCount = 128
const MaxGroupRegexParens = 64

// checkGroupOptions proves only pure schema decoding, regex syntax, status
// range syntax and load-balance strategy admission for the four supported group
// types. It neither evaluates regexes (potentially unbounded backtracking), nor
// constructs providers/health checks, expands membership or issues approval.
// All source YAML, including opaque fields, stays untouched.
func checkGroupOptions(ctx context.Context, seq *yaml.Node) error {
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return errors.New("group sequence required")
	}
	decoder := structure.NewDecoder(structure.Option{TagName: "group", WeaklyTypedInput: true})
	regexBytes, regexCount := 0, 0
	for _, n := range seq.Content {
		if err := ctx.Err(); err != nil {
			return err
		}
		var mapping map[string]any
		if n.Kind != yaml.MappingNode || n.Decode(&mapping) != nil {
			return errors.New("plain group mapping required")
		}
		o := GroupCommonOption{Lazy: true}
		if decoder.Decode(mapping, &o) != nil || o.Name == "" || o.Type == "" {
			return errors.New("invalid group option encoding")
		}
		var specific any
		switch o.Type {
		case "select":
			specific = &SelectorOption{}
		case "url-test":
			specific = &URLTestOption{}
		case "fallback":
			specific = &FallbackOption{}
		case "load-balance":
			specific = &LoadBalanceOption{}
		default:
			return errors.New("unsupported group type")
		}
		if decoder.Decode(mapping, specific) != nil {
			return errors.New("invalid group-specific option encoding")
		}
		if lb, ok := specific.(*LoadBalanceOption); ok {
			switch lb.Strategy {
			case "", "consistent-hashing", "round-robin", "sticky-sessions":
			default:
				return errors.New("unsupported load-balance strategy")
			}
		}
		if err := checkGroupStatus(o.ExpectedStatus); err != nil {
			return err
		}
		for _, expression := range []string{o.Filter, o.ExcludeFilter} {
			if expression == "" {
				continue
			}
			if len(expression) > MaxGroupRegexBytes {
				return errors.New("group regex compatibility budget exceeded")
			}
			parts := strings.Split(expression, "`")
			if len(parts) > MaxGroupRegexParts {
				return errors.New("group regex compatibility budget exceeded")
			}
			for _, part := range parts {
				if err := ctx.Err(); err != nil {
					return err
				}
				regexBytes += len(part)
				regexCount++
				if regexBytes > MaxGroupRegexTotalBytes || regexCount > MaxGroupRegexCount || strings.Count(part, "(") > MaxGroupRegexParens {
					return errors.New("group regex cumulative compatibility budget exceeded")
				}
				if _, err := regexp2.Compile(part, regexp2.None); err != nil {
					return errors.New("invalid group filter syntax")
				}
				if err := ctx.Err(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Mirrors the pinned common/utils unsigned range parser's admission only,
// including empty terms, bracket trimming, reversed bounds and uint64 parsing
// followed by uint16 conversion. Do NOT impose HTTP status/uint16 bounds that
// the runtime does not impose. No ranges are enumerated or regexes evaluated.
func checkGroupStatus(status string) error {
	if err := checkRuleRanges(status, 16, false, 0); err != nil {
		return errors.New("invalid group status range")
	}
	return nil
}
