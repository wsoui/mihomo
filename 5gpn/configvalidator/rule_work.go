package configvalidator

import (
	"context"
	"errors"

	"github.com/dlclark/regexp2"
)

// Explicit compatibility budgets, not runtime dialect restrictions. Compile is
// not matching: no timeout runner, runtime rules or provider initialization.
// These input/work caps complement, but do not replace, the worker watchdog.
const MaxRuleBytes = 1 << 20
const MaxRuleRegexBytes = 4 << 10
const MaxRuleRegexTotalBytes = 64 << 10
const MaxRuleRegexCount = 128
const MaxRuleRegexParens = 64

type ruleWork struct{ nodes, bytes, regexBytes, regexCount int }

func newRuleWork() *ruleWork { return &ruleWork{nodes: MaxTreeNodes} }

func (w *ruleWork) visit(ctx context.Context, raw string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w.nodes--
	w.bytes += len(raw)
	if w.nodes < 0 || w.bytes > MaxRuleBytes {
		return errors.New("rule compatibility work budget exceeded")
	}
	return nil
}

func (w *ruleWork) compile(ctx context.Context, pattern string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w.regexBytes += len(pattern)
	w.regexCount++
	if len(pattern) > MaxRuleRegexBytes || w.regexBytes > MaxRuleRegexTotalBytes || w.regexCount > MaxRuleRegexCount {
		return errors.New("rule regex compatibility budget exceeded")
	}
	// Conservative lexical cap: count all opening parentheses, even escaped or
	// character-class literals. No attempt to substitute a different regex parser.
	// Some valid complex patterns are deliberately outside this bounded subset.
	parens := 0
	for i := range pattern {
		if pattern[i] == '(' {
			parens++
			if parens > MaxRuleRegexParens {
				return errors.New("rule regex structure budget exceeded")
			}
		}
	}
	if _, err := regexp2.Compile(pattern, regexp2.IgnoreCase); err != nil {
		return errors.New("invalid rule regex syntax")
	}
	return ctx.Err()
}

// Only self-contained constructor admission is supported in classical data.
// Geodata/ASN, rule-set references and platform-dependent UID are not certified.
func staticRuleType(typ string) bool {
	switch typ {
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
		"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX",
		"NETWORK", "SRC-PORT", "DST-PORT", "IN-PORT", "DSCP",
		"PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD",
		"IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME", "AND", "OR", "NOT":
		return true
	}
	return false
}

// Parameter strings are case-sensitive after the rule parser's ASCII trimming.
// Unknown parameters are ignored by the pinned parser, not normalized/rejected.
func ruleParams(params []string) (src, noResolve bool) {
	for _, p := range params {
		if p == "src" {
			src = true
		}
		if p == "no-resolve" {
			noResolve = true
		}
	}
	return src, src || noResolve
}
