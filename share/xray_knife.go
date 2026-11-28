package share

// Subscription format decoding (Clash/Mihomo YAML, sing-box JSON, Xray JSON
// arrays, wrapped Base64) uses the vendored MIT-licensed package at
// share/xrayknife/subscription from github.com/lilendian0x00/xray-knife/v11@v11.5.1.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	xksub "github.com/xtls/libxray/share/xrayknife/subscription"
	"github.com/xtls/xray-core/infra/conf"
)

func parseShareLinkLine(line string) (*conf.OutboundDetourConfig, error) {
	outbound, err := parseOutboundShareLink(line)
	if err == nil {
		return outbound, nil
	}
	scheme, _, found := strings.Cut(strings.TrimSpace(line), "://")
	if found && strings.EqualFold(scheme, "vmess") {
		return parseLegacyVMessLink(line)
	}
	return nil, err
}

func parseWithXrayKnife(text string) (*conf.Config, error) {
	res, err := xksub.DecodeDetailed([]byte(text), xksub.DecodeOptions{})
	if err != nil {
		if errors.Is(err, xksub.ErrNoSupportedProxies) {
			return nil, errors.New("no valid outbound found")
		}
		return nil, errors.New("unsupported share format")
	}
	if res == nil || len(res.Links) == 0 {
		return nil, errors.New("unsupported share format")
	}
	config := &conf.Config{}
	for _, link := range res.Links {
		outbound, err := parseShareLinkLine(link)
		if err == nil {
			config.OutboundConfigs = append(config.OutboundConfigs, *outbound)
		}
	}
	if len(config.OutboundConfigs) == 0 {
		if res.Format == xksub.FormatPlain || res.Format == xksub.FormatBase64 {
			return nil, errors.New("unsupported share format")
		}
		return nil, errors.New("no valid outbound found")
	}
	return config, nil
}

type legacyVMessQRCode struct {
	V    any             `json:"v,omitempty"`
	Ps   string          `json:"ps,omitempty"`
	Add  string          `json:"add,omitempty"`
	Port any             `json:"port,omitempty"`
	ID   string          `json:"id,omitempty"`
	Aid  any             `json:"aid,omitempty"`
	Scy  string          `json:"scy,omitempty"`
	Net  string          `json:"net,omitempty"`
	Type string          `json:"type,omitempty"`
	Host string          `json:"host,omitempty"`
	Path string          `json:"path,omitempty"`
	Tls  string          `json:"tls,omitempty"`
	Sni  string          `json:"sni,omitempty"`
	Alpn string          `json:"alpn,omitempty"`
	Fp   string          `json:"fp,omitempty"`
	Pcs  string          `json:"pcs,omitempty"`
	Vcn  string          `json:"vcn,omitempty"`
	Ech  string          `json:"ech,omitempty"`
	Fm   json.RawMessage `json:"fm,omitempty"`
}

func parseLegacyVMessLink(line string) (*conf.OutboundDetourConfig, error) {
	trimmed := strings.TrimSpace(line)
	if len(trimmed) < len("vmess://") || !strings.EqualFold(trimmed[:len("vmess://")], "vmess://") {
		return nil, errors.New("invalid vmess link")
	}
	base, fragment, hasFragment := strings.Cut(trimmed, "#")
	remark := ""
	if hasFragment {
		if unescaped, err := url.PathUnescape(fragment); err == nil {
			remark = unescaped
		} else {
			remark = fragment
		}
	}

	payload := base[len("vmess://"):]
	if decoded, err := decodeBase64Text(payload); err == nil {
		var qr legacyVMessQRCode
		if err := json.Unmarshal([]byte(decoded), &qr); err == nil {
			if qr.Ps == "" {
				qr.Ps = remark
			}
			return qr.outbound()
		}
	}

	qr, err := parseShadowrocketVMessURL(base, remark)
	if err != nil {
		return nil, err
	}
	return qr.outbound()
}

func parseShadowrocketVMessURL(rawURL, fragmentRemark string) (*legacyVMessQRCode, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid vmess link")
	}
	decodedUserHost, err := decodeBase64Text(u.Host)
	if err != nil {
		return nil, err
	}
	inner, err := url.Parse("vmess://" + decodedUserHost)
	if err != nil || inner.User == nil {
		return nil, errors.New("invalid shadowrocket vmess link")
	}
	cipher := inner.User.Username()
	id, ok := inner.User.Password()
	if !ok || id == "" {
		return nil, errors.New("invalid shadowrocket vmess credentials")
	}
	addr := inner.Hostname()
	port := inner.Port()
	if addr == "" || port == "" {
		return nil, errors.New("invalid shadowrocket vmess endpoint")
	}

	query := u.Query()
	remark := query.Get("remarks")
	if remark == "" {
		remark = fragmentRemark
	}
	network := "tcp"
	switch strings.ToLower(strings.TrimSpace(query.Get("obfs"))) {
	case "websocket":
		network = "ws"
	case "", "none":
		network = "tcp"
	default:
		network = query.Get("obfs")
	}
	host := query.Get("obfsParam")
	tls := ""
	if query.Get("tls") == "1" {
		tls = "tls"
	}
	sni := query.Get("peer")
	if sni == "" && tls == "tls" {
		sni = host
	}

	return &legacyVMessQRCode{
		Ps:   remark,
		Add:  addr,
		Port: port,
		ID:   id,
		Scy:  cipher,
		Net:  network,
		Type: "none",
		Host: host,
		Path: query.Get("path"),
		Tls:  tls,
		Sni:  sni,
	}, nil
}

func (proxy legacyVMessQRCode) outbound() (*conf.OutboundDetourConfig, error) {
	addr := strings.Trim(strings.TrimSpace(proxy.Add), "[]")
	id := strings.TrimSpace(proxy.ID)
	if addr == "" || id == "" {
		return nil, errors.New("missing vmess address or id")
	}
	port, err := parseLegacyVMessPort(proxy.Port)
	if err != nil {
		return nil, err
	}

	outbound := &conf.OutboundDetourConfig{
		Protocol: "vmess",
	}
	setOutboundName(outbound, proxy.Ps)

	settings := conf.VMessOutboundConfig{
		Address:  parseAddress(addr),
		Port:     port,
		ID:       id,
		Security: strings.TrimSpace(proxy.Scy),
	}
	settingsRawMessage, err := convertJsonToRawMessage(settings)
	if err != nil {
		return nil, err
	}
	outbound.Settings = &settingsRawMessage

	streamSettings, err := proxy.buildStreamSettings()
	if err != nil {
		return nil, err
	}
	outbound.StreamSetting = streamSettings
	return outbound, nil
}

func parseLegacyVMessPort(raw any) (uint16, error) {
	var parsed int
	switch v := raw.(type) {
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, err
		}
		parsed = n
	case float64:
		if v != float64(int(v)) {
			return 0, errors.New("invalid vmess port")
		}
		parsed = int(v)
	case int:
		parsed = v
	case json.Number:
		n, err := strconv.Atoi(v.String())
		if err != nil {
			return 0, err
		}
		parsed = n
	default:
		n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", v)))
		if err != nil {
			return 0, err
		}
		parsed = n
	}
	if parsed <= 0 || parsed > 65535 {
		return 0, errors.New("vmess port out of range")
	}
	return uint16(parsed), nil
}

func (proxy legacyVMessQRCode) buildStreamSettings() (*conf.StreamConfig, error) {
	network, err := canonicalLegacyVMessNetwork(proxy.Net)
	if err != nil {
		return nil, err
	}

	fields := shareTransportFields{
		Network: network,
		Host:    proxy.Host,
		Path:    proxy.Path,
	}
	mode := strings.TrimSpace(proxy.Type)
	switch network {
	case "raw":
		fields.HeaderType = strings.ToLower(mode)
	case "grpc":
		fields.GrpcAuthority = proxy.Host
		fields.GrpcServiceName = proxy.Path
		if strings.EqualFold(mode, "gun") || strings.EqualFold(mode, "multi") {
			fields.GrpcMode = strings.ToLower(mode)
		}
	case "xhttp":
		if !strings.EqualFold(mode, "none") {
			fields.XHTTPMode = mode
		}
	}

	if fm := decodeLegacyFinalMask(proxy.Fm); fm != "" {
		fields.FMJSON = fm
	}

	streamSettings, err := buildStreamFromTransportFields(fields)
	if err != nil {
		return nil, err
	}

	switch strings.ToLower(strings.TrimSpace(proxy.Tls)) {
	case "", "none", "0", "false":
		streamSettings.Security = "none"
	case "tls", "1", "true":
		streamSettings.Security = "tls"
	default:
		return nil, fmt.Errorf("unsupported vmess security %q", proxy.Tls)
	}

	if streamSettings.Security == "tls" {
		tlsSettings := &conf.TLSConfig{
			Fingerprint:          proxy.Fp,
			ServerName:           proxy.Sni,
			PinnedPeerCertSha256: proxy.Pcs,
			VerifyPeerCertByName: proxy.Vcn,
			ECHConfigList:        proxy.Ech,
		}
		if tlsSettings.ServerName == "" && network == "ws" && proxy.Host != "" {
			host, _, _ := strings.Cut(proxy.Host, ",")
			tlsSettings.ServerName = strings.TrimSpace(host)
		}
		if proxy.Alpn != "" {
			tlsSettings.ALPN = new(conf.StringList(strings.Split(proxy.Alpn, ",")))
		}
		streamSettings.TLSSettings = tlsSettings
	}
	return streamSettings, nil
}

func canonicalLegacyVMessNetwork(network string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp", "raw":
		return "raw", nil
	case "ws", "websocket":
		return "ws", nil
	case "grpc", "gun":
		return "grpc", nil
	case "httpupgrade":
		return "httpupgrade", nil
	case "xhttp", "splithttp":
		return "xhttp", nil
	case "kcp", "mkcp":
		return "kcp", nil
	default:
		return "", fmt.Errorf("unsupported vmess transport %q", network)
	}
}

func decodeLegacyFinalMask(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		return strings.TrimSpace(asString)
	}
	return trimmed
}
