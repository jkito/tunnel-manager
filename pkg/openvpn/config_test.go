package openvpn

import (
	"net/netip"
	"strings"
	"testing"
)

const testCertBlob = `<key>
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIGEcd5S8WhCxXr56rUSIlF8/Dsi3D4TZvp9n8eanDx70
-----END PRIVATE KEY-----
</key>
<cert>
-----BEGIN CERTIFICATE-----
MIIBYjCCAQigAwIBAgIRAOFDAMcKmf3a5rYLybKObB8wCgYIKoZIzj0EAwIw
-----END CERTIFICATE-----
</cert>
<ca>
-----BEGIN CERTIFICATE-----
MIIBcjCCARigAwIBAgIBATAKBggqhkjOPQQDAjAfMR0wGwYDVQQDExRDT05U
-----END CERTIFICATE-----
</ca>
`

func TestBuildConfig(t *testing.T) {
	gw := Gateway{IP: netip.MustParseAddr("185.246.190.66"), Port: 8081, Protocol: "UDP"}
	config, err := BuildConfig(gw, []byte(testCertBlob))
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	got := string(config)

	for _, want := range []string{
		"client\n", "dev tun\n", "nobind\n", "tls-client\n",
		"remote-cert-tls server\n", "tls-version-min 1.2\n",
		"script-security 1\n", "setenv LEAPOPENVPN 1\n", "verb 3\n",
		"persist-tun\n", "user nobody\n", "connect-timeout 10\n",
		"pull-filter ignore ifconfig-ipv6\n", "pull-filter ignore route-ipv6\n",
		"remote 185.246.190.66 8081 udp\n",
		"<key>\n", "BEGIN PRIVATE KEY", "<cert>\n", "<ca>\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("config missing %q:\n%s", want, got)
		}
	}
}

func TestBuildConfigErrors(t *testing.T) {
	good := Gateway{IP: netip.MustParseAddr("1.2.3.4"), Port: 443, Protocol: "tcp"}
	cases := []struct {
		name   string
		gw     Gateway
		cert   string
		errMsg string
	}{
		{"invalid ip", Gateway{IP: netip.MustParseAddr("::1"), Port: 443, Protocol: "tcp"}, testCertBlob, "invalid gateway ip"},
		{"zero ip", Gateway{Port: 443, Protocol: "tcp"}, testCertBlob, "invalid gateway ip"},
		{"bad port", Gateway{IP: good.IP, Port: 0, Protocol: "tcp"}, testCertBlob, "invalid gateway port"},
		{"bad protocol", Gateway{IP: good.IP, Port: 443, Protocol: "kcp"}, testCertBlob, "unsupported protocol"},
		{"empty cert", good, "", "missing key or certificate"},
		{"cert without key", good, "-----BEGIN CERTIFICATE-----\nfoo\n-----END CERTIFICATE-----\n", "missing key or certificate"},
	}
	for _, tc := range cases {
		_, err := BuildConfig(tc.gw, []byte(tc.cert))
		if err == nil || !strings.Contains(err.Error(), tc.errMsg) {
			t.Errorf("%s: got %v, want error containing %q", tc.name, err, tc.errMsg)
		}
	}
}
