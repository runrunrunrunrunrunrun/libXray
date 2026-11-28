package share

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const validShareOutbound = `{"protocol":"vless","tag":"Keep","settings":{"address":"example.com","port":443,"id":"12345678-abcd-abcd-abcd-123456789abc","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}`

const legacyVMessQRCodeJSON = `{"v":"2","ps":"Legacy","add":"vm.example","port":"443","id":"` + testShareUUID + `","aid":"0","scy":"auto","net":"ws","path":"/ws","tls":"tls"}`

func TestConvertShareLinksSkipsInvalidCandidates(t *testing.T) {
	jsonText := `{"outbounds":[` + validShareOutbound + `,{"protocol":"freedom"},{"protocol":42},null,{"protocol":"vless","settings":{"id":"invalid"}}]}`
	for _, test := range []struct {
		name, text string
	}{
		{"links with headers", "Subscription export\n# comment\n\n" + ageTestShareLink + "\nvless://bad@example.com:443?encryption=none\nunknown://example.com"},
		{"links with unsupported Hysteria TLS", "hy2://auth@hy.example:443?insecure=1\n" + ageTestShareLink + "\nhysteria2://auth@hy.example:443?pinSHA256=bad"},
		{"links with invalid VMess", "vmess://not-a-valid-vmess-link\n" + ageTestShareLink},
		{"JSON elements", jsonText},
		{"base64 JSON", base64.StdEncoding.EncodeToString([]byte(jsonText))},
		{"base64 links", base64.StdEncoding.EncodeToString([]byte(ageTestShareLink + "\nvless://bad@example.com:443"))},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := ConvertShareLinksToXrayJson(test.text, "")
			if err != nil {
				t.Fatal(err)
			}
			assertShareOutbounds(t, result, 1)
		})
	}
}

func TestConvertShareLinksRejectsRemovedFormats(t *testing.T) {
	for _, input := range []struct {
		name, text string
	}{
		{"Mihomo JSON", `{"proxies":[{"name":"Node","type":"vless","server":"example.com","port":443,"uuid":"` + testShareUUID + `"}]}`},
		{"Hysteria realm URI", "hysteria2+realm://token@realm.example/name?auth=password"},
	} {
		t.Run(input.name, func(t *testing.T) {
			for _, encoding := range []struct {
				name, text string
			}{
				{"plaintext", input.text},
				{"base64", base64.StdEncoding.EncodeToString([]byte(input.text))},
				{"base64 URL", base64.RawURLEncoding.EncodeToString([]byte(input.text))},
			} {
				t.Run(encoding.name, func(t *testing.T) {
					result, err := ConvertShareLinksToXrayJson(encoding.text, "")
					if err == nil || result != nil {
						t.Fatalf("result = %s, error = %v", result, err)
					}
				})
			}
		})
	}
}

func TestConvertShareLinksXrayKnifeFormats(t *testing.T) {
	const clashYAML = `port: 7890
mode: Rule
proxies:
  - {name: VMess TLS, server: vm1.example.com, port: 443, type: vmess, uuid: ` + testShareUUID + `, alterId: 1, cipher: auto, tls: true, skip-cert-verify: false, udp: true}
  - {name: VMess Plain, server: vm2.example.com, port: 8080, type: vmess, uuid: ` + testShareUUID + `, alterId: 0, cipher: auto, tls: false}
  - {name: VLESS Reality, server: vl.example.com, port: 443, type: vless, uuid: ` + testShareUUID + `, flow: xtls-rprx-vision, tls: true, servername: example.com, client-fingerprint: chrome, reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: 00000000}}
  - {name: Trojan gRPC, server: tr.example.com, port: 443, type: trojan, password: tr-secret, network: grpc, sni: tr.example.com, grpc-opts: {grpc-service-name: svc}}
  - {name: SS Node, server: ss.example.com, port: 8388, type: ss, cipher: aes-256-gcm, password: ss-secret}
  - {name: Socks Node, server: sk.example.com, port: 1080, type: socks5, username: alice, password: bob}
  - {name: Hy2 Node, server: hy.example.com, port: 443, type: hysteria2, password: hy-password, sni: hy.example.com}
  - {name: Direct Entry, type: direct}
  - {name: Reject Entry, type: reject}
`
	const singboxJSON = `{
  "inbounds": [{"type": "mixed", "listen_port": 2080}],
  "outbounds": [
    {"type": "vless", "tag": "SB VLESS", "server": "sb-vl.example.com", "server_port": 443, "uuid": "` + testShareUUID + `", "tls": {"enabled": true, "server_name": "sb-vl.example.com"}},
    {"type": "vmess", "tag": "SB VMess", "server": "sb-vm.example.com", "server_port": 443, "uuid": "` + testShareUUID + `", "security": "auto", "tls": {"enabled": true, "server_name": "sb-vm.example.com"}, "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "cdn.example.com"}}},
    {"type": "trojan", "tag": "SB Trojan", "server": "sb-tr.example.com", "server_port": 443, "password": "pw", "tls": {"enabled": true, "server_name": "sb-tr.example.com"}},
    {"type": "shadowsocks", "tag": "SB SS", "server": "sb-ss.example.com", "server_port": 8388, "method": "aes-256-gcm", "password": "pw"},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {"final": "SB VLESS"}
}`
	const xrayArrayJSON = `[
  {
    "remarks": "Array Remark",
    "outbounds": [
      {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "arr.example.com", "port": 443, "users": [{"id": "` + testShareUUID + `", "encryption": "none"}]}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "arr.example.com"}}}
    ]
  }
]`
	const legacyGrpcJSON = `{"v":"2","ps":"Legacy gRPC","add":"grpc.example.com","port":"443","id":"` + testShareUUID + `","aid":"0","scy":"auto","net":"grpc","type":"none","path":"my-service","host":"grpc.example.com","tls":"tls"}`
	shadowrocketVMess := "vmess://" + base64.RawURLEncoding.EncodeToString([]byte("auto:"+testShareUUID+"@sr.example.com:443")) + "?remarks=SR%20Node&obfs=websocket&path=/sr&obfsParam=cdn.example.com&peer=cdn.example.com&tls=1"

	for _, tc := range []struct {
		name     string
		input    string
		wantTags []string
	}{
		{"Clash YAML", clashYAML, []string{"VMess TLS", "VMess Plain", "VLESS Reality", "Trojan gRPC", "SS Node", "Socks Node", "Hy2 Node"}},
		{"Clash YAML base64", base64.StdEncoding.EncodeToString([]byte(clashYAML)), []string{"VMess TLS", "VMess Plain", "VLESS Reality", "Trojan gRPC", "SS Node", "Socks Node", "Hy2 Node"}},
		{"VMessQrCode", "vmess://" + base64.StdEncoding.EncodeToString([]byte(legacyVMessQRCodeJSON)), []string{"Legacy"}},
		{"VMessQrCode URL-safe", "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(legacyGrpcJSON)), []string{"Legacy gRPC"}},
		{"VMessQrCode subscription base64", base64.StdEncoding.EncodeToString([]byte("vmess://" + base64.StdEncoding.EncodeToString([]byte(legacyVMessQRCodeJSON)) + "\n" + "vmess://" + base64.StdEncoding.EncodeToString([]byte(legacyGrpcJSON)))), []string{"Legacy", "Legacy gRPC"}},
		{"Shadowrocket VMess", shadowrocketVMess, []string{"SR Node"}},
		{"Sing-box JSON", singboxJSON, []string{"SB VLESS", "SB VMess", "SB Trojan", "SB SS"}},
		{"Xray JSON array", xrayArrayJSON, []string{"Array Remark"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := ConvertShareLinksToXrayJson(tc.input, "")
			if err != nil {
				t.Fatalf("ConvertShareLinksToXrayJson failed: %v", err)
			}
			assertFlatOutboundsWithTags(t, result, tc.wantTags)
		})
	}

	pair, err := GenerateAgeKeyPair(AgeKeyTypeX25519)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		plain    string
		wantTags []string
	}{
		{"Age Clash YAML", clashYAML, []string{"VMess TLS", "VMess Plain", "VLESS Reality", "Trojan gRPC", "SS Node", "Socks Node", "Hy2 Node"}},
		{"Age VMessQrCode", "vmess://" + base64.StdEncoding.EncodeToString([]byte(legacyVMessQRCodeJSON)), []string{"Legacy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := ConvertShareLinksToXrayJson(encryptAgeForTest(t, pair, tc.plain), pair.SecretKey)
			if err != nil {
				t.Fatalf("Age ConvertShareLinksToXrayJson failed: %v", err)
			}
			assertFlatOutboundsWithTags(t, result, tc.wantTags)
		})
	}
}

func assertFlatOutboundsWithTags(t *testing.T, result json.RawMessage, wantTags []string) {
	t.Helper()
	var doc struct {
		Outbounds []struct {
			Tag      string         `json:"tag"`
			Protocol string         `json:"protocol"`
			Settings map[string]any `json:"settings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(result, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Outbounds) != len(wantTags) {
		t.Fatalf("outbounds = %d, want %d; json=%s", len(doc.Outbounds), len(wantTags), result)
	}
	for i, wantTag := range wantTags {
		ob := doc.Outbounds[i]
		if ob.Tag != wantTag {
			t.Fatalf("outbound[%d].tag = %q, want %q", i, ob.Tag, wantTag)
		}
		if _, hasVNext := ob.Settings["vnext"]; hasVNext {
			t.Fatalf("outbound[%d] leaked vnext in flat settings: %v", i, ob.Settings)
		}
		if _, hasServers := ob.Settings["servers"]; hasServers {
			t.Fatalf("outbound[%d] leaked servers in flat settings: %v", i, ob.Settings)
		}
		if _, hasAddress := ob.Settings["address"]; !hasAddress {
			t.Fatalf("outbound[%d] missing flat address in settings: %v", i, ob.Settings)
		}
	}
}

func TestConvertShareLinksAllInvalidReturnsNoData(t *testing.T) {
	for _, input := range []string{
		`{"outbounds":[{"protocol":"freedom"}]}`,
		"vless://secret-not-a-uuid@example.com:443?encryption=none",
	} {
		result, err := ConvertShareLinksToXrayJson(input, "")
		if err == nil || err.Error() != "no valid outbound found" {
			t.Fatalf("error = %v", err)
		}
		if result != nil {
			t.Fatalf("unexpected data: %s", result)
		}
	}
	result, err := ConvertShareLinksToXrayJson(`{"outbounds":[]}`, "")
	if err == nil {
		t.Fatal("empty array succeeded")
	}
	if result != nil {
		t.Fatalf("unexpected data: %s", result)
	}
}

func TestConvertShareLinksMalformedDocumentReturnsNoData(t *testing.T) {
	for _, input := range []string{
		`{"outbounds":[`, `{"outbounds":"private-source"}`, `{"outbounds":null}`,
		"proxies: [", "proxies: private-source", "not a subscription",
	} {
		result, err := ConvertShareLinksToXrayJson(input, "")
		if err == nil || result != nil {
			t.Fatalf("result = %+v, error = %v", result, err)
		}
		if strings.Contains(err.Error(), "private-source") {
			t.Fatal("error leaked source")
		}
	}
}

func TestConvertShareLinksAgeSkipsInvalidCandidatesAndRedactsErrors(t *testing.T) {
	pair, err := GenerateAgeKeyPair(AgeKeyTypeX25519)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		ageTestShareLink + "\nvless://secret-not-a-uuid@example.com:443",
		`{"outbounds":[` + validShareOutbound + `,{"protocol":false}]}`,
		"hy2://age-password@hy.example:443#Age%20Hysteria",
	} {
		result, err := ConvertShareLinksToXrayJson(encryptAgeForTest(t, pair, input), pair.SecretKey)
		if err != nil {
			t.Fatal(err)
		}
		assertShareOutbounds(t, result, 1)
	}
	for _, input := range []string{
		"vless://secret-not-a-uuid@example.com:443",
		`{"outbounds":"private-source"}`,
		`{"proxies":[{"name":"Node","type":"vless","server":"example.com","port":443,"uuid":"` + testShareUUID + `"}]}`,
		"hysteria2://private-password@hy.example:443?insecure=1",
		"hy2://private-password@hy.example:443?obfs=unsupported",
	} {
		result, err := ConvertShareLinksToXrayJson(encryptAgeForTest(t, pair, input), pair.SecretKey)
		if err != ErrAgePlaintextUnsupported {
			t.Fatalf("error = %v", err)
		}
		if result != nil {
			t.Fatalf("unexpected data: %s", result)
		}
	}
	result, err := ConvertShareLinksToXrayJson(encryptAgeForTest(t, pair, ageTestShareLink), "private-invalid-key")
	if err != ErrAgeSecretKeyInvalid || result != nil {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
}

func assertShareOutbounds(t *testing.T, result json.RawMessage, count int) {
	t.Helper()
	var config struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(result, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Outbounds) != count {
		t.Fatalf("outbounds = %d, want %d", len(config.Outbounds), count)
	}
}
