package share

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

// ConvertShareLinksToXrayJson parses share links or an Age-encrypted subscription.
// The returned JSON contains only projected, buildable outbounds.
func ConvertShareLinksToXrayJson(links, secretKey string) (json.RawMessage, error) {
	text, encrypted, err := decryptShareText(links, secretKey)
	if err != nil {
		return nil, err
	}
	config, err := parseShareCandidates(text, true)
	if err != nil {
		if encrypted {
			return nil, ErrAgePlaintextUnsupported
		}
		return nil, err
	}
	config, err = filterBuildableOutbounds(config)
	if err == nil {
		var raw json.RawMessage
		raw, err = marshalShareConfigJSON(config)
		if err == nil {
			return raw, nil
		}
	}
	if encrypted {
		return nil, ErrAgePlaintextUnsupported
	}
	// Builder errors can contain credentials or whole source values.
	return nil, errors.New("no valid outbound found")
}

func parseShareCandidates(links string, allowBase64 bool) (*conf.Config, error) {
	text := strings.TrimSpace(FixWindowsReturn(links))
	config := &conf.Config{}
	if strings.HasPrefix(text, "{") {
		var document struct {
			Outbounds []json.RawMessage `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(text), &document); err != nil || document.Outbounds == nil {
			if cfg, xkErr := parseWithXrayKnife(text); xkErr == nil {
				return cfg, nil
			}
			return nil, errors.New("invalid share JSON outbounds")
		}
		if looksLikeSingboxOutbounds(document.Outbounds) {
			if cfg, xkErr := parseWithXrayKnife(text); xkErr == nil {
				return cfg, nil
			}
		}
		for _, raw := range document.Outbounds {
			var outbound conf.OutboundDetourConfig
			if err := json.Unmarshal(raw, &outbound); err == nil {
				config.OutboundConfigs = append(config.OutboundConfigs, outbound)
			}
		}
		return config, nil
	}
	if strings.HasPrefix(text, "[") {
		if cfg, err := parseWithXrayKnife(text); err == nil {
			return cfg, nil
		}
		return nil, errors.New("invalid share JSON outbounds")
	}
	if hasShareSchemeLine(text) {
		for raw := range strings.SplitSeq(text, "\n") {
			line := strings.TrimSpace(raw)
			// Ignore subscription comments and text headers.
			scheme, _, found := strings.Cut(line, "://")
			if !found || strings.ContainsAny(scheme, " \t#") {
				continue
			}
			outbound, err := parseShareLinkLine(line)
			if err == nil {
				config.OutboundConfigs = append(config.OutboundConfigs, *outbound)
			}
		}
		return config, nil
	}
	if allowBase64 {
		if decoded, err := decodeBase64Text(text); err == nil {
			if cfg, err := parseShareCandidates(decoded, false); err == nil {
				return cfg, nil
			}
		}
	}
	if cfg, err := parseWithXrayKnife(text); err == nil {
		return cfg, nil
	}
	return nil, errors.New("unsupported share format")
}

func looksLikeSingboxOutbounds(rawOutbounds []json.RawMessage) bool {
	hasType := false
	for _, raw := range rawOutbounds {
		var entry map[string]any
		if err := json.Unmarshal(raw, &entry); err != nil {
			continue
		}
		if proto, _ := entry["protocol"].(string); proto != "" {
			return false
		}
		if typ, _ := entry["type"].(string); typ != "" {
			hasType = true
		}
	}
	return hasType
}
