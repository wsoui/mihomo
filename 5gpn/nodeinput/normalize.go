// Package nodeinput normalizes node input as data, without runtime constructors.
package nodeinput

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/metacubex/mihomo/common/convert"

	"gopkg.in/yaml.v3"
)

var supportedURISchemes = map[string]struct{}{
	"anytls":          {},
	"http":            {},
	"https":           {},
	"hy2":             {},
	"hy2+realm":       {},
	"hysteria":        {},
	"hysteria2":       {},
	"hysteria2+realm": {},
	"mierus":          {},
	"socks":           {},
	"socks5":          {},
	"socks5h":         {},
	"ss":              {},
	"ssr":             {},
	"trojan":          {},
	"tuic":            {},
	"vless":           {},
	"vmess":           {},
}

var prohibitedProxyTypes = map[string]struct{}{
	"openvpn":   {},
	"tailscale": {},
	"wireguard": {},
	"zerotier":  {},
}

// sing-mux protocols refused at the import boundary.
//
// h2mux is broken for every x/net this fork can build against. x/net v0.55
// rewrote http2 as a thin wrapper over net/http's implementation, and sing-mux
// builds its client from a bare http2.Transport it never registers: v0.55 and
// v0.56 nil-deref on the first dial (SIGSEGV, not an error return), and v0.57+
// stop crashing only because the missing init was added -- the session still
// never completes a request. There is no published sing-mux that works against
// the rewritten package, and upstream mihomo keeps h2mux out of its own
// long-running mux test for the same reason (listener/inbound/mux_test.go).
//
// So an imported node carrying this protocol is a process crash waiting for its
// first use. Rejecting it here costs one import error; letting it through costs
// the whole runtime. smux and yamux are unaffected and stay allowed.
//
// This is deliberately not conditioned on smux.enabled. The field is inert
// while disabled, but it stays in the stored node and the crash is then one
// toggle away, which is the wrong trade for a fault that takes the process
// down rather than failing the connection.
var prohibitedMuxProtocols = map[string]struct{}{
	"h2mux": {},
}

// rejectProhibitedMux preserves the historical import crash guard without
// constructing runtime adapters.
func rejectProhibitedMux(mapping map[string]any) error {
	muxMapping, ok := mapping["smux"].(map[string]any)
	if !ok {
		return nil
	}
	protocol, ok := muxMapping["protocol"].(string)
	if !ok {
		return nil
	}
	if _, prohibited := prohibitedMuxProtocols[strings.ToLower(strings.TrimSpace(protocol))]; prohibited {
		return fmt.Errorf("mux protocol %q is not supported", protocol)
	}
	return nil
}

func Parse(content []byte) ([]*yaml.Node, error) {
	if len(content) > MaxImportBytes {
		return nil, fmt.Errorf("%w: imported content exceeds %d bytes", ErrInvalidInput, MaxImportBytes)
	}
	content = bytes.TrimPrefix(content, []byte{0xef, 0xbb, 0xbf})
	if len(bytes.TrimSpace(content)) == 0 {
		return nil, fmt.Errorf("%w: imported content is empty", ErrInvalidInput)
	}
	if !utf8.Valid(content) {
		return nil, fmt.Errorf("%w: imported content is not valid UTF-8", ErrInvalidInput)
	}

	items, structured, structuredErr := parseStructuredProxyYAML(content)
	if structured {
		if structuredErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, structuredErr)
		}
		return validateImportedNodes(items)
	}
	if structuredErr != nil && looksStructuredYAML(content) {
		return nil, fmt.Errorf("%w: invalid proxy YAML", ErrInvalidInput)
	}

	items, err := parseURIList(content)
	if err != nil {
		if structuredErr != nil {
			return nil, fmt.Errorf("%w: content is neither supported proxy YAML nor a valid URI list: %v", ErrInvalidInput, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return validateImportedNodes(items)
}

func parseStructuredProxyYAML(content []byte) ([]*yaml.Node, bool, error) {
	document, err := decodeSingleYAML(content)
	if err != nil {
		return nil, false, err
	}
	if len(document.Content) != 1 {
		return nil, false, fmt.Errorf("YAML document has no root value")
	}
	root := document.Content[0]
	if root.Kind == yaml.AliasNode {
		return nil, true, fmt.Errorf("top-level YAML aliases are not supported")
	}
	switch root.Kind {
	case yaml.MappingNode:
		nameNode, _, err := mappingValue(root, "name")
		if err != nil {
			return nil, true, err
		}
		typeNode, _, err := mappingValue(root, "type")
		if err != nil {
			return nil, true, err
		}
		if nameNode != nil || typeNode != nil {
			if nameNode == nil || typeNode == nil {
				return nil, true, fmt.Errorf("a single proxy mapping requires both name and type")
			}
			return []*yaml.Node{root}, true, nil
		}
		// Historical subscription imports extract proxies only; other root
		// fields are never forwarded to the typed writer or adopted.
		proxies, _, err := mappingValue(root, "proxies")
		if err != nil {
			return nil, true, err
		}
		if proxies == nil {
			return nil, true, fmt.Errorf("mapping must be a proxy or contain top-level proxies")
		}
		if proxies.Kind == yaml.AliasNode || proxies.Kind != yaml.SequenceNode {
			return nil, true, fmt.Errorf("top-level proxies must be a concrete sequence")
		}
		return append([]*yaml.Node(nil), proxies.Content...), true, nil
	case yaml.SequenceNode:
		return append([]*yaml.Node(nil), root.Content...), true, nil
	case yaml.ScalarNode:
		return nil, false, nil
	default:
		return nil, true, fmt.Errorf("unsupported YAML root kind")
	}
}

func looksStructuredYAML(content []byte) bool {
	trimmed := strings.TrimSpace(string(content))
	return strings.HasPrefix(trimmed, "{") ||
		strings.HasPrefix(trimmed, "[") ||
		strings.HasPrefix(trimmed, "-") ||
		strings.HasPrefix(trimmed, "name:") ||
		strings.HasPrefix(trimmed, "type:") ||
		strings.HasPrefix(trimmed, "proxies:")
}

func parseURIList(content []byte) ([]*yaml.Node, error) {
	text := strings.TrimSpace(string(content))
	if !strings.Contains(text, "://") {
		decoded, err := decodeSubscriptionBase64(text)
		if err != nil {
			return nil, fmt.Errorf("subscription is not valid Base64")
		}
		if len(decoded) > MaxImportBytes {
			return nil, fmt.Errorf("decoded subscription exceeds %d bytes", MaxImportBytes)
		}
		if !utf8.Valid(decoded) {
			return nil, fmt.Errorf("decoded subscription is not valid UTF-8")
		}
		text = strings.TrimSpace(string(decoded))
	}

	var items []*yaml.Node
	for index, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		mappings, err := convertStrictLine(line)
		if err != nil {
			return nil, fmt.Errorf("URI line %d: %w", index+1, err)
		}
		for _, mapping := range mappings {
			if len(items) >= MaxStaticNodes {
				return nil, fmt.Errorf("proxy list exceeds node limit")
			}
			var node yaml.Node
			if err := node.Encode(mapping); err != nil {
				return nil, fmt.Errorf("URI line %d: encode converted proxy: %w", index+1, err)
			}
			items = append(items, &node)
		}
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("URI list contains no nodes")
	}
	return items, nil
}

func convertStrictLine(line string) ([]map[string]any, error) {
	scheme, _, found := strings.Cut(line, "://")
	if !found {
		return nil, fmt.Errorf("missing URI scheme")
	}
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if _, supported := supportedURISchemes[scheme]; !supported {
		return nil, fmt.Errorf("unsupported URI scheme")
	}
	if scheme == "mierus" {
		if err := validateMieruLine(line); err != nil {
			return nil, err
		}
	}
	if scheme == "vmess" {
		if err := validateLegacyVMessJSON(line); err != nil {
			return nil, err
		}
	}

	// The legacy converter logs raw malformed V-share lines. Preflight its
	// only logging branches so credentials can never reach those branches.
	if scheme == "vless" || scheme == "vmess" {
		if err := preflightVShare(line, scheme); err != nil {
			return nil, err
		}
	}
	mappings, err := convert.ConvertsV2Ray([]byte(line))
	if err != nil || len(mappings) == 0 {
		return nil, fmt.Errorf("URI could not be converted")
	}
	if scheme == "mierus" {
		parsed, _ := url.Parse(line)
		if len(mappings) != len(parsed.Query()["port"]) {
			return nil, fmt.Errorf("mierus URI was only partially converted")
		}
	}
	for _, mapping := range mappings {
		stabilizeConvertedProxy(mapping)
		server, ok := mapping["server"].(string)
		if !ok || strings.TrimSpace(server) == "" {
			return nil, fmt.Errorf("converted proxy has no server")
		}
		if err := rejectProhibitedMux(mapping); err != nil {
			return nil, fmt.Errorf("converted proxy uses an unsupported mux: %v", err)
		}
	}
	return mappings, nil
}

func decodeSubscriptionBase64(text string) ([]byte, error) {
	text = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, text)
	if text == "" {
		return nil, fmt.Errorf("empty Base64 subscription")
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
	}
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(text)
		if err == nil {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("invalid Base64 subscription")
}

func validateMieruLine(line string) error {
	parsed, err := url.Parse(line)
	if err != nil {
		return fmt.Errorf("invalid mierus URI")
	}
	ports := parsed.Query()["port"]
	protocols := parsed.Query()["protocol"]
	if len(ports) == 0 || len(ports) != len(protocols) {
		return fmt.Errorf("mierus URI requires matching port and protocol values")
	}
	baseName := parsed.Fragment
	if baseName == "" {
		baseName = parsed.Query().Get("profile")
	}
	if baseName == "" {
		baseName = parsed.Hostname()
	}
	names := make(map[string]struct{}, len(ports))
	for index, port := range ports {
		name := fmt.Sprintf("%s:%s/%s", baseName, port, protocols[index])
		if _, exists := names[name]; exists {
			return fmt.Errorf("mierus URI contains duplicate node names")
		}
		names[name] = struct{}{}
	}
	for _, port := range ports {
		if strings.Contains(port, "-") {
			parts := strings.Split(port, "-")
			if len(parts) != 2 {
				return fmt.Errorf("invalid mierus port range")
			}
			for _, part := range parts {
				value, err := strconv.Atoi(part)
				if err != nil || value < 1 || value > 65535 {
					return fmt.Errorf("invalid mierus port range")
				}
			}
			continue
		}
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return fmt.Errorf("invalid mierus port")
		}
	}
	return nil
}

func validateLegacyVMessJSON(line string) error {
	_, body, _ := strings.Cut(line, "://")
	decoded, err := convert.TryDecodeBase64(body)
	if err != nil || !bytes.HasPrefix(bytes.TrimSpace(decoded), []byte("{")) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(decoded))
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("invalid legacy vmess JSON")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("legacy vmess JSON has trailing content")
	}
	return nil
}

func stabilizeConvertedProxy(mapping map[string]any) {
	for _, optionKey := range []string{"ws-opts"} {
		options, ok := mapping[optionKey].(map[string]any)
		if !ok {
			continue
		}
		headers, ok := options["headers"].(map[string]any)
		if !ok {
			continue
		}
		if _, generated := headers["User-Agent"]; generated {
			headers["User-Agent"] = "Mozilla/5.0"
		}
	}
}

func validateImportedNodes(items []*yaml.Node) ([]*yaml.Node, error) {
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: proxy list is empty", ErrInvalidInput)
	}
	if len(items) > MaxStaticNodes {
		return nil, fmt.Errorf("%w: proxy list exceeds %d nodes", ErrInvalidInput, MaxStaticNodes)
	}
	for index, item := range items {
		if item == nil || item.Kind == yaml.AliasNode || item.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%w: proxy %d must be a concrete mapping", ErrInvalidInput, index)
		}
		if containsYAMLReference(item) {
			return nil, fmt.Errorf("%w: proxy %d contains a YAML anchor or alias", ErrInvalidInput, index)
		}
		if _, err := proxyName(item, true); err != nil {
			return nil, fmt.Errorf("%w: proxy %d: %v", ErrInvalidInput, index, err)
		}
		typeNode, _, err := mappingValue(item, "type")
		if err != nil {
			return nil, fmt.Errorf("%w: proxy %d: %v", ErrInvalidInput, index, err)
		}
		proxyType, err := scalarString(typeNode, "proxy type")
		if err != nil {
			return nil, fmt.Errorf("%w: proxy %d: %v", ErrInvalidInput, index, err)
		}
		if _, prohibited := prohibitedProxyTypes[strings.ToLower(strings.TrimSpace(proxyType))]; prohibited {
			return nil, fmt.Errorf("%w: proxy %d uses prohibited type %q", ErrInvalidInput, index, proxyType)
		}
		if err := defaultProxyProtocol(item); err != nil {
			return nil, fmt.Errorf("%w: proxy %d: %v", ErrInvalidInput, index, err)
		}
		var mapping map[string]any
		if err := item.Decode(&mapping); err != nil {
			return nil, fmt.Errorf("%w: proxy %d cannot be decoded", ErrInvalidInput, index)
		}
		if err := rejectProhibitedMux(mapping); err != nil {
			return nil, fmt.Errorf("%w: proxy %d: %v", ErrInvalidInput, index, err)
		}
	}
	return items, nil
}

func defaultProxyProtocol(item *yaml.Node) error {
	value, _, err := mappingValue(item, "proxy-protocol")
	if err != nil {
		return err
	}
	if value != nil {
		return nil
	}
	item.Content = append(item.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxy-protocol"},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false"},
	)
	return nil
}

func containsYAMLReference(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if node.Kind == yaml.AliasNode || node.Anchor != "" {
		return true
	}
	for _, child := range node.Content {
		if containsYAMLReference(child) {
			return true
		}
	}
	return false
}

const (
	MaxImportBytes = 1 << 20
	MaxStaticNodes = 512
	MaxNameBytes   = 256
)

var ErrInvalidInput = errors.New("invalid node input")

// Normalize keeps complete mappings, credentials and opaque nested fields.
// This is normalization/structural checking only, never semantic approval.
func Normalize(content []byte, single bool) ([]byte, []string, error) {
	items, err := Parse(content)
	if err != nil {
		return nil, nil, err
	}
	if single && len(items) != 1 {
		return nil, nil, fmt.Errorf("%w: exactly one node required", ErrInvalidInput)
	}
	names := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		name, e := proxyName(item, false)
		if e != nil || seen[name] {
			return nil, nil, fmt.Errorf("%w: invalid or duplicate names", ErrInvalidInput)
		}
		seen[name] = true
		names = append(names, name)
	}
	root := items[0]
	if !single {
		root = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxies"}, {Kind: yaml.SequenceNode, Tag: "!!seq", Content: items}}}
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err = enc.Encode(root); err != nil {
		return nil, nil, err
	}
	if err = enc.Close(); err != nil {
		return nil, nil, err
	}
	if out.Len() > MaxImportBytes {
		return nil, nil, fmt.Errorf("%w: normalized input exceeds limit", ErrInvalidInput)
	}
	return out.Bytes(), names, nil
}

func DecodeSubscriptionBase64(text string) ([]byte, error) { return decodeSubscriptionBase64(text) }

func preflightVShare(line, scheme string) error {
	_, body, _ := strings.Cut(line, "://")
	if scheme == "vmess" {
		if _, err := standardBase64(body); err == nil {
			return nil
		}
	}
	u, err := url.Parse(line)
	if err != nil {
		return fmt.Errorf("invalid share URI")
	}
	if scheme == "vless" {
		if h, err := standardBase64(u.Host); err == nil {
			u.Host = string(h)
		}
	}
	if u.Hostname() == "" || u.Port() == "" {
		return fmt.Errorf("share URI requires server and port")
	}
	network := strings.ToLower(u.Query().Get("type"))
	if network == "ws" || network == "httpupgrade" {
		if ed := u.Query().Get("ed"); ed != "" {
			if _, err := strconv.Atoi(ed); err != nil {
				return fmt.Errorf("invalid early data size")
			}
		}
	}
	return nil
}

func decodeSingleYAML(raw []byte) (*yaml.Node, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("document is empty")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("multiple YAML documents are not allowed")
	}
	if err := plainTree(&document); err != nil {
		return nil, err
	}
	return &document, nil
}

func proxyName(item *yaml.Node, normalize bool) (string, error) {
	item = resolvedNode(item)
	if item.Kind != yaml.MappingNode {
		return "", fmt.Errorf("proxy entry must be a mapping")
	}
	nameNode, _, err := mappingValue(item, "name")
	if err != nil {
		return "", err
	}
	name, err := scalarString(nameNode, "proxy name")
	if err != nil {
		return "", err
	}
	clean, err := normalizeName(name)
	if err != nil {
		return "", err
	}
	if normalize {
		resolvedNode(nameNode).Value = clean
		return clean, nil
	}
	if clean != name {
		return "", fmt.Errorf("proxy name must not have leading or trailing whitespace")
	}
	return name, nil
}

func normalizeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("proxy name must not be empty")
	}
	if len([]byte(name)) > MaxNameBytes {
		return "", fmt.Errorf("proxy name exceeds %d bytes", MaxNameBytes)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("proxy name contains an ASCII control character")
		}
	}
	return name, nil
}

func mappingValue(mapping *yaml.Node, key string) (*yaml.Node, int, error) {
	mapping = resolvedNode(mapping)
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil, -1, fmt.Errorf("expected a mapping while reading %q", key)
	}
	var value *yaml.Node
	valueIndex := -1
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		keyNode := resolvedNode(mapping.Content[index])
		if keyNode.Kind != yaml.ScalarNode || keyNode.Value != key {
			continue
		}
		if value != nil {
			return nil, -1, fmt.Errorf("mapping key %q is defined more than once", key)
		}
		value = mapping.Content[index+1]
		valueIndex = index + 1
	}
	return value, valueIndex, nil
}

func scalarString(node *yaml.Node, label string) (string, error) {
	node = resolvedNode(node)
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag == "!!null" {
		return "", fmt.Errorf("%s must be a string", label)
	}
	var value string
	if err := node.Decode(&value); err != nil {
		return "", fmt.Errorf("%s must be a string: %w", label, err)
	}
	return value, nil
}

func resolvedNode(node *yaml.Node) *yaml.Node {
	seen := make(map[*yaml.Node]struct{})
	for node != nil && node.Kind == yaml.AliasNode && node.Alias != nil {
		if _, exists := seen[node]; exists {
			return node
		}
		seen[node] = struct{}{}
		node = node.Alias
	}
	return node
}

func plainTree(doc *yaml.Node) error {
	type entry struct {
		n     *yaml.Node
		depth int
	}
	stack := []entry{{doc, 0}}
	count := 0
	for len(stack) > 0 {
		e := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		count++
		n := e.n
		if n == nil || e.depth > 32 || count+len(stack)+len(n.Content) > 100000 || len(n.Value) > MaxImportBytes {
			return fmt.Errorf("YAML budget exceeded")
		}
		if n.Anchor != "" || n.Alias != nil || n.Kind == yaml.AliasNode {
			return fmt.Errorf("YAML references unsupported")
		}
		switch n.Kind {
		case yaml.DocumentNode:
			if len(n.Content) != 1 {
				return fmt.Errorf("invalid document")
			}
		case yaml.MappingNode:
			if n.Tag != "!!map" || len(n.Content)%2 != 0 {
				return fmt.Errorf("plain mapping required")
			}
			seen := map[string]bool{}
			for i := 0; i < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Value == "<<" || seen[k.Value] {
					return fmt.Errorf("unique plain keys required")
				}
				seen[k.Value] = true
			}
		case yaml.SequenceNode:
			if n.Tag != "!!seq" {
				return fmt.Errorf("plain sequence required")
			}
		case yaml.ScalarNode:
			switch n.Tag {
			case "!!str", "!!bool", "!!int", "!!float", "!!null", "!!timestamp":
			default:
				return fmt.Errorf("plain scalar required")
			}
		default:
			return fmt.Errorf("unsupported YAML")
		}
		for _, child := range n.Content {
			stack = append(stack, entry{child, e.depth + 1})
		}
	}
	return nil
}

// Match converter.tryDecodeBase64 exactly, not its broader exported URL-safe
// decoder: a different branch choice could enter its raw-URI warning logger.
func standardBase64(s string) ([]byte, error) {
	if raw, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	return base64.StdEncoding.DecodeString(s)
}
