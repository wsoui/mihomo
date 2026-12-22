package configvalidator

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/trie"
	"go4.org/netipx"
	"gopkg.in/yaml.v3"
)

const maxRuleProviderEntries = 128
const maxRuleProviderLines = 100000
const maxRuleProviderLineBytes = 16 << 10

// checkRuleProviderOptions validates the pinned type-only declaration schema,
// supported inline domain/IP-CIDR and bounded static classical payloads, and
// exact manifest-pinned text or strict YAML assets for file/HTTP vehicles. It
// never opens paths, fetches URLs, or imports a provider constructor.
func checkRuleProviderOptions(ctx context.Context, root *yaml.Node, assets *AssetSnapshot) error {
	n := field(root, "rule-providers")
	if n == nil {
		if assets != nil && len(assets.ruleEntries) != 0 {
			return errors.New("unbound rule provider content evidence")
		}
		return nil
	}
	if n.Kind != yaml.MappingNode || len(n.Content)/2 > maxRuleProviderEntries {
		return errors.New("rule provider map budget exceeded")
	}
	decoder := structure.NewDecoder(structure.Option{TagName: "provider", WeaklyTypedInput: true})
	seenAssets := map[string]bool{}
	work := newRuleWork()
	for i := 0; i < len(n.Content); i += 2 {
		if err := ctx.Err(); err != nil {
			return err
		}
		name, decl := n.Content[i].Value, n.Content[i+1]
		if !nameOK(name) || decl.Kind != yaml.MappingNode {
			return errors.New("invalid rule provider declaration")
		}
		var mapping map[string]any
		if decl.Decode(&mapping) != nil {
			return errors.New("invalid rule provider encoding")
		}
		var schema ruleProviderSchema
		if err := decoder.Decode(mapping, &schema); err != nil {
			return errors.New("invalid rule provider encoding")
		}
		if err := validateRuleProviderSchema(ctx, schema); err != nil {
			return err
		}
		if len(schema.Payload) > 0 {
			if err := checkInlineRuleProviderWork(ctx, schema, work); err != nil {
				return err
			}
		}
		if schema.Type == "inline" {
			continue
		}
		if schema.Format == "mrs" {
			return errors.New("MRS rule provider content unsupported")
		}
		if assets == nil {
			continue // declaration syntax only; no external content/provenance claim
		}
		wantKind := "rule-provider-text"
		if schema.Format == "" || schema.Format == "yaml" {
			wantKind = "rule-provider-yaml"
		}
		entry, ok := assets.ruleEntries[name]
		blob, haveBlob := assets.ruleBlobs[name]
		declDigest, err := declarationDigest(decl)
		if err != nil || !ok || !haveBlob || entry.Kind != wantKind || entry.Declaration != declDigest {
			return errors.New("rule provider content evidence unavailable")
		}
		if err := checkRuleProviderTextWork(ctx, schema.Behavior, schema.Format, blob, work); err != nil {
			return err
		}
		seenAssets[name] = true
	}
	if assets != nil && len(seenAssets) != len(assets.ruleEntries) {
		return errors.New("unbound rule provider content evidence")
	}
	return nil
}

func validateRuleProviderSchema(ctx context.Context, s ruleProviderSchema) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch s.Behavior {
	case "domain", "ipcidr", "classical":
	default:
		return errors.New("unsupported rule provider behavior")
	}
	switch s.Format { // ParseRuleFormat defaults empty to yaml, including inline.
	case "", "yaml", "text", "mrs":
	default:
		return errors.New("unsupported rule provider format")
	}
	switch s.Type {
	case "inline":
	case "file":
		if s.Path == "" {
			return errors.New("file rule provider path required")
		}
	case "http":
		if s.URL == "" {
			return errors.New("HTTP rule provider URL required")
		}
	default:
		return errors.New("unsupported rule provider vehicle")
	}
	return nil
}

func checkInlineRuleProvider(ctx context.Context, s ruleProviderSchema) error {
	return checkInlineRuleProviderWork(ctx, s, newRuleWork())
}

func checkInlineRuleProviderWork(ctx context.Context, s ruleProviderSchema, work *ruleWork) error {
	if len(s.Payload) > maxRuleProviderLines {
		return errors.New("inline rule provider line budget exceeded")
	}
	total := 0
	for _, line := range s.Payload {
		if err := ctx.Err(); err != nil {
			return err
		}
		total += len(line)
		if len(line) > maxRuleProviderLineBytes || total > MaxNodeBytes {
			return errors.New("inline rule provider payload budget exceeded")
		}
		if line == "" { // the pinned inline builder skips empty strings
			continue
		}
		switch s.Behavior {
		case "domain":
			if strings.ContainsRune(line, '/') {
				return errors.New("invalid inline domain rule")
			}
			if _, err := trie.ValidAndSplitDomain(line); err != nil {
				return errors.New("invalid inline domain rule")
			}
		case "ipcidr":
			p, err := netip.ParsePrefix(line)
			if err != nil || !netipx.RangeOfPrefix(p).IsValid() {
				return errors.New("invalid inline CIDR rule")
			}
		case "classical":
			if err := checkClassicalRule(ctx, line, work); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkRuleProviderText(ctx context.Context, behavior, format string, raw []byte) error {
	return checkRuleProviderTextWork(ctx, behavior, format, raw, newRuleWork())
}

func checkRuleProviderTextWork(ctx context.Context, behavior, format string, raw []byte, work *ruleWork) error {
	if len(raw) == 0 || len(raw) > MaxAssetBytes {
		return errors.New("rule provider asset size unsupported")
	}
	if format == "" || format == "yaml" {
		return checkRuleProviderYAMLWork(ctx, behavior, raw, work)
	}
	if format != "text" {
		return errors.New("rule provider asset format unsupported")
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) > maxRuleProviderLines {
		return errors.New("rule provider line budget exceeded")
	}
	for _, line := range lines {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(line) > maxRuleProviderLineBytes {
			return errors.New("rule provider line exceeds budget")
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		switch behavior {
		case "domain":
			if strings.ContainsRune(line, '/') {
				return errors.New("invalid domain rule provider content")
			}
			if _, err := trie.ValidAndSplitDomain(line); err != nil {
				return errors.New("invalid domain rule provider content")
			}
		case "ipcidr":
			p, err := netip.ParsePrefix(line)
			if err != nil || !netipx.RangeOfPrefix(p).IsValid() {
				return errors.New("invalid CIDR rule provider content")
			}
		case "classical":
			if err := checkClassicalRule(ctx, line, work); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkRuleProviderYAMLWork mirrors the pinned YAML transport's payload/rules
// document shape, but admits only a strict single-document sequence subset.
// The runtime silently skips malformed/unrelated YAML lines; this gate rejects
// them to avoid treating partial evidence as complete content.
func checkRuleProviderYAMLWork(ctx context.Context, behavior string, raw []byte, work *ruleWork) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	doc, err := parse(raw, MaxAssetBytes)
	if err != nil {
		return errors.New("invalid rule provider YAML content")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || len(root.Content) != 2 {
		return errors.New("rule provider YAML requires one payload or rules field")
	}
	key, seq := root.Content[0].Value, root.Content[1]
	if key != "payload" && key != "rules" || seq.Kind != yaml.SequenceNode || seq.Style&yaml.FlowStyle != 0 || len(seq.Content) == 0 || len(seq.Content) > maxRuleProviderLines {
		return errors.New("rule provider YAML sequence unsupported")
	}
	// The pinned line-oriented YAML loader ignores the first line as the
	// payload/rules header, then decodes one first item from every later physical
	// line. Constrain this subset to exactly that block shape: no inline sequence,
	// folded/multiline scalar or multiple items on one line can be silently lost.
	lines := strings.Split(string(raw), "\n")
	headerSeen, bodyCount := false, 0
	for i, line := range lines {
		if err := ctx.Err(); err != nil {
			return err
		}
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if i+1 == root.Content[0].Line {
			if !strings.HasPrefix(trim, key+":") {
				return errors.New("rule provider YAML header unsupported")
			}
			rest := strings.TrimSpace(strings.TrimPrefix(trim, key+":"))
			if rest != "" && !strings.HasPrefix(rest, "#") {
				return errors.New("inline rule provider YAML payload unsupported")
			}
			headerSeen = true
			continue
		}
		if !headerSeen || i+1 < root.Content[0].Line || !strings.HasPrefix(trim, "-") || len(trim) == 1 || trim[1] != ' ' && trim[1] != '\t' {
			return errors.New("rule provider YAML must contain one item per block line")
		}
		bodyCount++
	}
	if !headerSeen || bodyCount != len(seq.Content) {
		return errors.New("rule provider YAML has unbound lines")
	}
	seenLines := map[int]bool{}
	for _, item := range seq.Content {
		if err := ctx.Err(); err != nil {
			return err
		}
		if item.Line <= root.Content[0].Line || seenLines[item.Line] || item.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			return errors.New("rule provider YAML entries must occupy separate block lines")
		}
		seenLines[item.Line] = true
	}
	for _, item := range seq.Content {
		if err := ctx.Err(); err != nil {
			return err
		}
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" || item.Value == "" {
			return errors.New("rule provider YAML entries must be nonempty strings")
		}
		if len(item.Value) > maxRuleProviderLineBytes {
			return errors.New("rule provider YAML entry exceeds budget")
		}
		if behavior == "classical" {
			if err := checkClassicalRule(ctx, item.Value, work); err != nil {
				return err
			}
		} else if behavior == "domain" {
			if strings.ContainsRune(item.Value, '/') {
				return errors.New("invalid domain YAML rule")
			}
			if _, err := trie.ValidAndSplitDomain(item.Value); err != nil {
				return errors.New("invalid domain YAML rule")
			}
		} else if behavior == "ipcidr" {
			if _, err := netip.ParsePrefix(item.Value); err != nil {
				return errors.New("invalid CIDR YAML rule")
			}
		} else {
			return errors.New("unsupported rule provider behavior")
		}
	}
	return nil
}

// Classical strategy uses needTarget=false even at its top level. What looks
// like a target on ordinary rules is an ignored parameter, while a comma in a
// regex stays part of its pattern. No target or provider name is resolved here.
func checkClassicalRule(ctx context.Context, raw string, work *ruleWork) error {
	remaining := MaxTreeNodes
	return walkRulePayload(ctx, raw, false, true, nil, nil, nil, &remaining, nil, work)
}
