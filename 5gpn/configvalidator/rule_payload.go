package configvalidator

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// checkRulePayload checks only self-contained, deterministic payload syntax.
// Geodata availability, provider contents and runtime platform capabilities
// cannot be certified from a candidate tree and remain outstanding gates.
func checkRulePayload(typ, payload string) error {
	return checkRulePayloadWork(context.Background(), typ, payload, newRuleWork())
}

func checkRulePayloadWork(ctx context.Context, typ, payload string, work *ruleWork) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch typ {
	case "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX":
		if _, err := netip.ParsePrefix(payload); err != nil {
			return errors.New("invalid rule IP prefix")
		}
		return nil
	case "NETWORK":
		if v := strings.ToUpper(payload); v != "TCP" && v != "UDP" {
			return errors.New("unsupported rule network")
		}
	case "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
		// Use the already-pinned runtime regex dialect; stdlib regexp would
		// incorrectly reject supported lookaround and backreferences. Compile
		// only: no matching, timeout runner or runtime rule construction.
		return work.compile(ctx, payload)
	case "SRC-PORT", "DST-PORT", "IN-PORT":
		return checkRuleRanges(payload, 16, true, 0)
	case "UID":
		return checkRuleRanges(payload, 32, true, 0)
	case "DSCP":
		return checkRuleRanges(payload, 8, false, 63)
	case "IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME":
		for _, v := range strings.Split(payload, "/") {
			v = strings.TrimSpace(v)
			if v == "" {
				return errors.New("empty rule list element")
			}
			if typ == "IN-TYPE" {
				switch strings.ToUpper(v) {
				case "SOCKS", "HTTP", "HTTPS", "SOCKS4", "SOCKS5", "SHADOWSOCKS", "SNELL", "VMESS", "VLESS", "REDIR", "TPROXY", "TROJAN", "TUNNEL", "TUN", "TUIC", "HYSTERIA2", "ANYTLS", "MIERU", "SUDOKU", "TRUSTTUNNEL", "SHADOWQUIC", "INNER":
				default:
					return errors.New("unknown inbound rule type")
				}
			}
		}
	}
	return nil
}

// Match common/utils.NewUnsignedRanges without importing that package's
// unrelated runtime dependencies. In particular it parses uint64 THEN casts
// to the destination width, accepts reversed endpoints and skips empty list
// elements. Tightening that legacy behavior here would break compatibility;
// this function must not silently normalize the candidate.
func checkRuleRanges(payload string, bits uint, require bool, maximum uint64) error {
	payload = strings.TrimSpace(payload)
	if payload == "" || payload == "*" {
		if require {
			return errors.New("nonempty rule ranges required")
		}
		return nil
	}
	items := strings.Split(strings.ReplaceAll(payload, ",", "/"), "/")
	if len(items) > 28 {
		return errors.New("too many rule ranges")
	}
	count := 0
	for _, item := range items {
		if item == "" {
			continue
		}
		count++
		item = strings.TrimSpace(item)
		if item == "" {
			continue // NewUnsignedRange's whitespace-only segment is [0,0].
		}
		ends := strings.Split(item, "-")
		if len(ends) > 2 {
			return errors.New("invalid rule range")
		}
		for _, end := range ends {
			v, err := strconv.ParseUint(strings.Trim(end, "[ ]"), 10, 64)
			if err != nil {
				return errors.New("invalid rule range number")
			}
			v &= (uint64(1) << bits) - 1
			if maximum != 0 && v > maximum {
				return errors.New("rule range exceeds allowed maximum")
			}
		}
	}
	if require && count == 0 {
		return errors.New("nonempty rule ranges required")
	}
	return nil
}
