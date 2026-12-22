package nodes

import (
	"fmt"

	"github.com/metacubex/mihomo/5gpn/nodeinput"
	"github.com/metacubex/mihomo/adapter"
	"gopkg.in/yaml.v3"
)

func parseImportedProxies(content []byte) ([]*yaml.Node, error) {
	items, err := nodeinput.Parse(content)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid node content", ErrInvalidInput)
	}
	for i, item := range items {
		var mapping map[string]any
		if err := item.Decode(&mapping); err != nil {
			return nil, fmt.Errorf("%w: node %d cannot be decoded", ErrInvalidInput, i)
		}
		if _, err := adapter.ParseProxy(mapping); err != nil {
			return nil, fmt.Errorf("%w: node %d is invalid", ErrInvalidInput, i)
		}
	}
	return items, nil
}
func decodeSubscriptionBase64(s string) ([]byte, error) { return nodeinput.DecodeSubscriptionBase64(s) }
