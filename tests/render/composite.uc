// Composite exits without a router: the engine config of a group of members (detour.engines render). Runs where
// ucode is:   ucode -L <detour root>/usr/share/ucode tests/render/composite.uc     (exit 1 on a failure)
'use strict';
import * as fs from 'fs';
import * as engines from 'detour.engines';

let fails = 0;
function ok(what, c, got) { if (c) print('  ok   ', what, '\n'); else { fails++; print('  FAIL ', what, got != null ? ' (got ' + sprintf('%J', got) + ')' : '', '\n'); } }

const D = '/tmp/composite-test';
fs.mkdir(D);
function file(n, o) { const f = D + '/' + n + '.json'; fs.writefile(f, sprintf('%J', o)); return f; }
const sbA = file('a', { type: 'vless', server: 'a.example.org', server_port: 443, uuid: '00000000-0000-0000-0000-000000000001', tls: { enabled: true, server_name: 'a.example.org' } });
const sbB = file('b', { type: 'trojan', server: 'b.example.org', server_port: 443, password: 'x', tls: { enabled: true, server_name: 'b.example.org' } });
const xrA = file('xa', { protocol: 'vless', settings: { vnext: [ { address: 'a.example.org', port: 443, users: [ { id: '00000000-0000-0000-0000-000000000001', encryption: 'none' } ] } ] }, streamSettings: { network: 'tcp', security: 'tls', tlsSettings: { serverName: 'a.example.org' } } });
const xrB = file('xb', { protocol: 'trojan', settings: { servers: [ { address: 'b.example.org', port: 443, password: 'x' } ] }, streamSettings: { network: 'tcp', security: 'tls', tlsSettings: { serverName: 'b.example.org' } } });
const mem = (exit, type, outbound, extra) => ({ name: exit + '_eng', exit, label: uc(exit), type, outbound, via: null, via_dev: null, fragment: false, enabled: true, ...(extra ?? {}) });

print('== sing-box: a urltest over the members, each its own way\n');
let r = engines.render({ name: 'grp_eng', type: 'singbox', idx: 201, device: 'grptun', strategy: 'best', check_interval: 30,
	members: [ mem('na', 'singbox', sbA, { via: 'hop', via_dev: 'wg_hop' }), mem('nb', 'singbox', sbB, { fragment: true }) ] });
ok('rendered', !r.error, r.error);
let outs = r.config?.outbounds ?? [];
let byTag = {}; for (let o in outs) byTag[o.tag] = o;
ok('two servers s1, s2', byTag.s1?.server == 'a.example.org' && byTag.s2?.server == 'b.example.org', map(outs, (o) => o.tag));
ok('urltest out over s1, s2 every 30s', byTag.out?.type == 'urltest' && join(',', byTag.out.outbounds) == 's1,s2' && byTag.out.interval == '30s', byTag.out);
ok('a switch closes the connections through the member it leaves', byTag.out?.interrupt_exist_connections === true, byTag.out);
let r0 = engines.render({ name: 'grp_eng', type: 'singbox', idx: 201, device: 'grptun', strategy: 'best', check_interval: 30, interrupt: false,
	members: [ mem('na', 'singbox', sbA), mem('nb', 'singbox', sbB) ] });
ok('interrupt off: connections kept', !r0.error && filter(r0.config?.outbounds ?? [], (o) => o.type == 'urltest')[0]?.interrupt_exist_connections == null, r0.error);
ok('member a through its via', byTag.s1?.bind_interface == 'wg_hop', byTag.s1?.bind_interface);
ok('member b direct', byTag.s2?.bind_interface == null, byTag.s2?.bind_interface);
ok('fragmentation only on b', byTag.s2?.tls?.fragment === true && !byTag.s1?.tls?.fragment, [ byTag.s1?.tls, byTag.s2?.tls ]);
ok('the underlay mark on both', byTag.s1?.routing_mark && byTag.s2?.routing_mark, null);
ok('the API and the check inbound', r.config?.experimental?.clash_api && length(filter(r.config.inbounds, (i) => i.tag == 'check')) == 1, null);

print('== sing-box: one member chosen\n');
r = engines.render({ name: 'grp_eng', type: 'singbox', idx: 201, device: 'grptun', pick: 'nb',
	members: [ mem('na', 'singbox', sbA, { via: 'hop', via_dev: 'wg_hop' }), mem('nb', 'singbox', sbB, { fragment: true }) ] });
outs = r.config?.outbounds ?? [];
ok('only b, as out, with its fragmentation', length(outs) == 1 && outs[0].tag == 'out' && outs[0].server == 'b.example.org' && outs[0].tls?.fragment === true && !outs[0].bind_interface, outs);

print('== Xray: the strategies\n');
for (let st, want in { best: 'leastPing', round_robin: 'roundRobin', random: 'random', least_load: 'leastLoad' }) {
	r = engines.render({ name: 'grx_eng', type: 'xray', idx: 202, device: 'grxtun', strategy: st, check_interval: 45,
		members: [ mem('xa', 'xray', xrA, { via: 'hop', via_dev: 'wg_hop' }), mem('xb', 'xray', xrB) ] });
	const b = r.config?.routing?.balancers?.[0];
	ok(st + ' -> ' + want, !r.error && b?.strategy?.type == want && join(',', b.selector) == 's1,s2', r.error ?? b);
	if (st == 'least_load') ok('least_load: the burst observatory every 45s', r.config?.burstObservatory?.pingConfig?.interval == '45s' && !r.config?.observatory, r.config?.burstObservatory);
	else ok(st + ': the observatory every 45s', r.config?.observatory?.probeInterval == '45s', r.config?.observatory);
}
const xo = {}; for (let o in r.config.outbounds) xo[o.tag] = o;
ok('xray member a through its via', xo.s1?.streamSettings?.sockopt?.interface == 'wg_hop', xo.s1?.streamSettings?.sockopt);
ok('xray member b direct', xo.s2?.streamSettings?.sockopt?.interface == null, xo.s2?.streamSettings?.sockopt);

print('== refused\n');
r = engines.render({ name: 'grp_eng', type: 'singbox', idx: 201, device: 'grptun', members: [ mem('na', 'singbox', sbA), mem('xa', 'xray', xrA) ] });
ok('a member of another engine', r.error && index(r.error, 'xa') >= 0, r.error);
r = engines.render({ name: 'grp_eng', type: 'singbox', idx: 201, device: 'grptun', members: [ mem('na', 'singbox', sbA, { via: 'gone', via_bad: true }) ] });
ok('a member whose via is gone', r.error && index(r.error, 'gone') >= 0, r.error);
r = engines.render({ name: 'grp_eng', type: 'singbox', idx: 201, device: 'grptun', members: [] });
ok('no members', !!r.error, r.error);

print('== a subscription checks every 60 s\n');
const subf = file('sub', [ { type: 'vless', server: 'a.example.org', server_port: 443, uuid: '00000000-0000-0000-0000-000000000001' }, { type: 'vless', server: 'b.example.org', server_port: 443, uuid: '00000000-0000-0000-0000-000000000002' } ]);
r = engines.render({ name: 'zz_sub_eng', type: 'singbox', idx: 203, device: 'zztun', outbound: subf });
const ut = filter(r.config?.outbounds ?? [], (o) => o.type == 'urltest')[0];
ok('urltest every 60s', ut?.interval == '60s', ut);
ok('a subscription keeps its connections on a switch', ut?.interrupt_exist_connections == null, ut);

for (let f in fs.lsdir(D) ?? []) fs.unlink(D + '/' + f);
fs.rmdir(D);
print(fails ? 'RESULT: FAIL\n' : 'RESULT: PASS\n');
exit(fails ? 1 : 0);
