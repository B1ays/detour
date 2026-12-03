'use strict';

import * as xray from 'detour.xray';

const owned = { '10': true, '11': true, '12': true, '13': true, '14': true };
const tables = {
	tcp: join('\n', [
		'0: 00000000:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 10',
		'1: 0108A8C0:20FB 086433C6:C000 01 00000000:00000000 00:00000000 00000000 0 0 11',
		'2: 0108A8C0:A000 016433C6:01BB 01 00000000:00000000 00:00000000 00000000 0 0 12',
		'3: 0108A8C0:A001 016433C6:01BB 01 00000000:00000000 00:00000000 00000000 0 0 99'
	]),
	tcp6: '4: 0000000000000000FFFF00000108A8C0:A002 0000000000000000FFFF0000026433C6:01BB 02 00000000:00000000 00:00000000 00000000 0 0 13',
	udp: '5: 0108A8C0:A003 036433C6:0035 01 00000000:00000000 00:00000000 00000000 0 0 14'
};
const sockets = xray.owned_sockets(owned, tables, true);
assert(length(keys(sockets)) == 3, 'only owned outgoing sockets are counted');
assert(sockets['tcp|192.168.8.1|40962|198.51.100.2|443']?.inode == '13', 'IPv4-mapped sockets use the IPv4 tuple');
assert(sockets['udp|192.168.8.1|40963|198.51.100.3|53']?.inode == '14', 'connected UDP is visible');
const big = xray.owned_sockets({ '12': true }, {
	tcp: '2: C0A80801:A000 C6336401:01BB 01 00000000:00000000 00:00000000 00000000 0 0 12'
}, false);
assert(big['tcp|192.168.8.1|40960|198.51.100.1|443']?.inode == '12', 'big-endian proc format');

const unconnected = '0: 00000000000000000000000000000000:A004 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 15';
const udp = xray.owned_sockets({ '15': true }, { udp6: unconnected }, true);
assert(udp['udp|40964']?.inode == '15', 'index an unconnected Xray UDP socket by local port');
const udp4 = { proto: 'udp', src: '192.168.8.1', sport: 40964, dst: '198.51.100.3', dport: 53 };
const udp6 = { ...udp4, src: '2001:db8::1', dst: '2001:db8::2' };
assert(xray.match_outbound(udp, udp4, true), 'unconnected dual-stack UDP can send to IPv4');
assert(xray.match_outbound(udp, udp6, true), 'unconnected dual-stack UDP can send to IPv6');
assert(!xray.match_outbound(udp, udp4, false), 'require observed local original-direction traffic');
const ipv4 = xray.owned_sockets({ '15': true }, {
	udp: '0: 0108A8C0:A004 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 15'
}, true);
assert(xray.match_outbound(ipv4, udp4, true), 'match the bound IPv4 source address');
assert(!xray.match_outbound(ipv4, { ...udp4, src: '192.168.8.2' }, true), 'reject a different source address');
assert(!xray.match_outbound(ipv4, udp6, true), 'reject IPv6 for an IPv4 socket');
const shared = xray.owned_sockets({ '15': true }, {
	udp6: unconnected,
	udp: '0: 00000000:A004 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 99'
}, true);
assert(!xray.match_outbound(shared, udp4, true), 'reject a port shared with a non-Xray socket');
assert(xray.match_outbound(sockets, { ...udp4, sport: 40963 }, false)?.inode == '14',
	'connected UDP still matches its exact tuple without route evidence');
assert(xray.match_outbound(udp, udp4, true).inode == null, 'weak attribution does not permit deleting a flow');

const attrs = 'src=192.168.8.1 dst=198.51.100.1 sport=40960 dport=443 packets=3 bytes=250 ' +
	'src=198.51.100.1 dst=192.168.8.1 sport=443 dport=40960 packets=7 bytes=920 mark=0 id=52';
const ct = xray.tracked('tcp 6 100 ESTABLISHED ' + attrs);
const end = xray.tracked('[DESTROY] tcp 6 10 ESTABLISHED ' + attrs);
assert(ct.id == end.id && ct.state == end.state && ct.up == 250 && ct.down == 920, 'conntrack snapshots and events match');
assert(xray.tracked('conntrack v1: 1 flow entries') == null, 'ignore conntrack diagnostics');
const path = xray.route(ct, { mark: 0x31900, device: 'test-tunnel' });
assert(path.pol == 25 && path.exit == 3 && path.via_device == 'test-tunnel', 'route comes from the observed packet');
assert(!xray.route(ct, null).direct, 'an unknown route is not direct');
assert(xray.close({ source: xray.SOURCE, inode: '12' }).error, 'closing is disabled by default');
print('ok: external Xray sockets, conntrack and route attribution\n');
