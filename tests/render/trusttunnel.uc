// TrustTunnel without a router: links, the endpoint's TOML, the client's config (detour.tt). Runs where ucode is:
//   ucode -L <detour root>/usr/share/ucode tests/render/trusttunnel.uc     (exit 1 on a failure)
'use strict';
import * as tt from 'detour.tt';

let fails = 0;
function ok(what, c, got) { if (c) print('  ok   ', what, '\n'); else { fails++; print('  FAIL ', what, got != null ? ' (got ' + sprintf('%J', got) + ')' : '', '\n'); } }

print('== TrustTunnel: links, TOML, the client config\n');
// a self-signed certificate for tt1.lab (test data only)
const PEM = '-----BEGIN CERTIFICATE-----\nMIIBeTCCAR+gAwIBAgIUXbO7/n7RelJt5/TXH+pF6o+IX5MwCgYIKoZIzj0EAwIw\nEjEQMA4GA1UEAwwHdHQxLmxhYjAeFw0yNjEyMDgxODE4MzhaFw0zNjEyMDUxODE4\nMzhaMBIxEDAOBgNVBAMMB3R0MS5sYWIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC\nAAQRb8W4BBlFvqLJHa2e8/FKqJQJzVOdb/4mMMITZblB6fK0K8j3VbrfvzcijIWp\noLw7MNye1tYjYfaedwBRJcPIo1MwUTAdBgNVHQ4EFgQUOoszP+qLdj8vxonVvbsP\n4vma8xYwHwYDVR0jBBgwFoAUOoszP+qLdj8vxonVvbsP4vma8xYwDwYDVR0TAQH/\nBAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiAwhCj0+sUq69X8IXer7nl9DFHXWCXt\nMEFOwQKrH7CzvwIhAIAsaUtm7rf7r4lxb771mDaYhiFI4FP1UwpWG9RlXCVO\n-----END CERTIFICATE-----\n';
const base = { type: 'trusttunnel', hostname: 'vpn.example.org', addresses: [ '203.0.113.5:443', '[2001:db8::1]:8443' ],
	username: 'u1', password: 'p"w\\1', custom_sni: 'cdn.example.net', has_ipv6: true, skip_verification: false,
	upstream_protocol: 'http3', tls_profile: 'firefox', anti_dpi: true, client_random: 'a0b0', name: 'Example',
	dns_upstreams: [ 'tls://1.1.1.1' ] };
const n = tt.normalize(base);
ok('normalize accepts a full server', !n.error, n.error);
const link = tt.to_link(n.outbound);
ok('to_link: tt://?', match(link, /^tt:\/\/\?[A-Za-z0-9_-]+$/), link);
const back = tt.parse_link(link);
ok('link round trip', !back.error && sprintf('%J', back.outbound) == sprintf('%J', n.outbound), back.error ?? back.outbound);
ok('the name from the link', back.remark == 'Example', back.remark);

const conf = tt.render(n.outbound, { device: 'ttxtun', bind: '' }).config;
for (let l in [ 'hostname = "vpn.example.org"', 'addresses = ["203.0.113.5:443", "[2001:db8::1]:8443"]', 'password = "p\\"w\\\\1"',
	'upstream_protocol = "http3"', 'device_name = "ttxtun"', 'included_routes = []', 'change_system_dns = false',
	'killswitch_enabled = false', 'custom_sni = "cdn.example.net"' ])
	ok('config: ' + l, index(conf, l) >= 0, null);
ok('config: no loglevel line', !match(conf, /(^|\n)loglevel/), null);

// the endpoint's export (--format toml): a certificate in """, comments, a ' string
const toml = '# exported\n[endpoint]\nhostname = "tt1.lab"  # the name\naddresses = ["10.199.11.2:443"]\nusername = \'lab\'\n' +
	'password = "labpass1"\nhas_ipv6 = false\nskip_verification = false\ncertificate = """\n' + PEM + '"""\nupstream_protocol = "http2"\n';
const t = tt.from_toml(toml);
ok('TOML read', !t.error && t.outbound?.hostname == 'tt1.lab' && t.outbound?.username == 'lab' && t.outbound?.has_ipv6 === false, t.error ?? t.outbound);
ok('TOML certificate kept', t.outbound?.certificate == PEM, t.outbound?.certificate);
const t2 = tt.parse_link(tt.to_link(t.outbound));
ok('certificate through a link (DER) and back', t2.outbound?.certificate == PEM, t2.error ?? t2.outbound?.certificate);
ok('TOML: a value with garbage after it is no TOML', !tt.from_toml('[endpoint]\nhostname = "a" b\n')?.outbound, null);

// what must be refused
ok('incomplete server', !!tt.missing({ type: 'trusttunnel', hostname: 'a' }), null);
ok('unknown protocol', !!tt.normalize({ ...base, upstream_protocol: 'http1' }).error, null);
ok('unknown TLS profile', !!tt.normalize({ ...base, tls_profile: 'netscape' }).error, null);
ok('subscription over http refused', !!tt.normalize({ ...base, subscription_url: 'http://x/sub' }).error, null);
ok('prefix and key not both', !!tt.normalize({ ...base, client_random_auth_key: 'ff' }).error, null);
ok('control characters refused', !!tt.normalize({ ...base, password: 'a\nb' }).error, null);
ok('not a link', !!tt.parse_link('tt://?@@@').error, null);
const sub = tt.parse_link(tt.to_link({ type: 'trusttunnel', subscription_url: 'https://u:p@vpn.example.org/subscription' }));
ok('a link of the subscription only', !sub.error && sub.outbound?.subscription_url == 'https://u:p@vpn.example.org/subscription', sub.error ?? sub.outbound);

print('RESULT: ', fails ? 'FAIL' : 'PASS', '\n');
exit(fails ? 1 : 0);
