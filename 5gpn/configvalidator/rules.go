package configvalidator

import (
	"context"
	"errors"
	"strings"
)

// splitRule mirrors rules/common.ParseRulePayload's target positions, ASCII
// space trimming, and comma-bearing payloads without importing runtime rules.
// Unknown parameter tokens are retained; the pinned parser ignores them.
func splitRule(raw string, needTarget bool) (typ, payload, target string) {
	typ, payload, target, _ = splitRuleParams(raw, needTarget)
	return
}

func splitRuleParams(raw string, needTarget bool) (typ, payload, target string, params []string) {
	items := strings.Split(raw, ",")
	for i := range items {
		items[i] = strings.Trim(items[i], " ")
	}
	typ = strings.ToUpper(items[0])
	if len(items) < 2 {
		return
	}
	switch typ {
	case "MATCH":
		target = items[1]
	case "NOT", "OR", "AND", "SUB-RULE", "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
		if needTarget {
			target = items[len(items)-1]
			items = items[:len(items)-1]
		}
		payload = strings.Join(items[1:], ",")
	default:
		payload = items[1]
		if len(items) > 2 {
			if needTarget {
				target = items[2]
				if len(items) > 3 {
					params = items[3:]
				}
			} else {
				params = items[2:]
			}
		}
	}
	return
}

// logicChildren reproduces the pinned logic parser's parenthesis-range
// selection in linear time. It deliberately does not invent a stricter comma
// grammar: the runtime ignores text between child ranges and accepts empty
// AND/OR lists. Parentheses inside regex payloads have the same meaning here as
// in the runtime logic wrapper. Pure payload validity is a separate gate.
func logicChildren(ctx context.Context, payload string) ([]string, error) {
	if !strings.HasPrefix(payload, "(") || !strings.HasSuffix(payload, ")") {
		return nil, errors.New("logic payload requires parentheses")
	}
	type span struct{ start, end int }
	var roots, children []span
	depth, start, childStart := 0, 0, 0
	for i := 0; i < len(payload); i++ {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		switch payload[i] {
		case '(':
			if depth == 0 {
				start = i
			} else if depth == 1 {
				childStart = i
			}
			depth++
			if depth > MaxDepth {
				return nil, errors.New("logic nesting compatibility budget exceeded")
			}
		case ')':
			depth--
			if depth < 0 {
				return nil, errors.New("unbalanced logic parentheses")
			}
			if depth == 0 {
				roots = append(roots, span{start, i})
			} else if depth == 1 {
				children = append(children, span{childStart, i})
			}
			if len(roots)+len(children) > MaxTreeNodes {
				return nil, errors.New("logic reference compatibility budget exceeded")
			}
		}
	}
	if depth != 0 {
		return nil, errors.New("unbalanced logic parentheses")
	}
	selected := roots
	if len(roots) == 1 && roots[0].start == 0 && roots[0].end == len(payload)-1 {
		selected = children
	}
	out := make([]string, 0, len(selected))
	for _, r := range selected {
		out = append(out, payload[r.start+1:r.end])
	}
	return out, nil
}

// ruleReferences checks nested references, wrapper grammar and self-contained
// payload syntax, NOT geodata availability or provider contents. The
// caller supplies the target and sub-rule graph checks; nested rules do not
// carry targets, and MATCH/SUB-RULE are forbidden inside logic by the dialect.
func ruleReferences(ctx context.Context, raw string, named, providers map[string]bool, subRule func(string) error, remaining *int) error {
	return ruleReferencesAssets(ctx, raw, named, providers, subRule, remaining, nil)
}

func ruleReferencesAssets(ctx context.Context, raw string, named, providers map[string]bool, subRule func(string) error, remaining *int, assetCheck func(string, string) error) error {
	return walkRulePayload(ctx, raw, true, false, named, providers, subRule, remaining, assetCheck, newRuleWork())
}

func walkRulePayload(ctx context.Context, raw string, needTarget, classical bool, named, providers map[string]bool, subRule func(string) error, remaining *int, assetCheck func(string, string) error, work *ruleWork) error {
	type pending struct {
		raw   string
		depth int
	}
	stack := []pending{{raw: raw}}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if err := work.visit(ctx, p.raw); err != nil {
			return err
		}
		*remaining = *remaining - 1
		if *remaining < 0 || p.depth > MaxDepth {
			return errors.New("rule reference compatibility budget exceeded")
		}
		typ, payload, target, _ := splitRuleParams(p.raw, needTarget && p.depth == 0)
		if classical && !staticRuleType(typ) {
			return errors.New("classical rule constructor unsupported")
		}
		if needTarget && p.depth == 0 {
			if target == "" {
				return errors.New("rule target required")
			}
			if typ == "SUB-RULE" {
				if err := subRule(target); err != nil {
					return err
				}
			} else if !named[target] {
				return errors.New("rule proxy reference not found")
			}
		} else if typ == "MATCH" || typ == "SUB-RULE" {
			return errors.New("MATCH/SUB-RULE forbidden inside logic")
		}
		if typ != "MATCH" && payload == "" {
			return errors.New("rule payload required")
		}
		if err := checkRulePayloadWork(ctx, typ, payload, work); err != nil {
			return err
		}
		if assetCheck != nil {
			if err := assetCheck(typ, payload); err != nil {
				return err
			}
		}
		switch typ {
		case "SUB-RULE", "AND", "OR", "NOT":
			if typ == "SUB-RULE" {
				payload = "(" + payload + ")"
			}
			children, err := logicChildren(ctx, payload)
			if err != nil {
				return err
			}
			if (typ == "SUB-RULE" || typ == "NOT") && len(children) != 1 {
				return errors.New("single-condition logic requires exactly one rule")
			}
			if len(children)+len(stack) > *remaining {
				return errors.New("rule reference compatibility budget exceeded")
			}
			for _, child := range children {
				stack = append(stack, pending{child, p.depth + 1})
			}
		case "RULE-SET":
			if !providers[payload] {
				return errors.New("rule provider reference not found")
			}
		case "MATCH", "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
			"GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN", "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR",
			"IP-SUFFIX", "SRC-IP-SUFFIX", "SRC-PORT", "DST-PORT", "IN-PORT", "DSCP", "PROCESS-NAME", "PROCESS-PATH",
			"PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD",
			"NETWORK", "UID", "IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME":
		default:
			return errors.New("unsupported rule type")
		}
	}
	return nil
}
