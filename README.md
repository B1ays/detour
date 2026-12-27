# Detour for OpenWrt

**English** | [Русский](README.ru.md)

Policy-based routing for a home OpenWrt router: which traffic goes through a VPN, which goes directly, and which is blocked. Failover between several VPN exits and a kernel-level kill-switch: traffic meant for the VPN never leaves outside the tunnel.

![OpenWrt](https://img.shields.io/badge/OpenWrt-25.12%20%7C%20snapshot-00B5E2?logo=openwrt&logoColor=white)
![Package manager](https://img.shields.io/badge/packages-apk-informational)
![Language](https://img.shields.io/badge/language-ucode-yellow)
![License](https://img.shields.io/badge/license-MIT-green)

<img src="docs/promo/en/hero.png" alt="Detour: the Overview page in LuCI" width="800">

Detour ships as regular OpenWrt packages (`apk`) plus a section in the LuCI web interface (**Services → Detour**). It is written in ucode, OpenWrt's built-in scripting language, so the packages are architecture-independent (`noarch`) and need no compilation.

📖 **Full documentation: [the Detour wiki](https://github.com/B1ays/detour/wiki)** (in Russian) — every page and option of the interface, the configuration file, the command line and troubleshooting.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
- [Command line](#command-line)
- [Architecture](#architecture)
- [Building from source](#building-from-source)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [License](#license)

## Features

**Policies**

<img src="docs/promo/en/policies.png" alt="Routing: policies in LuCI" width="640">

- Three kinds of policies: through VPN exits, **direct** (never through a tunnel) and **block**.
- What a policy matches: addresses and subnets, domains with subdomains, devices (by MAC), ports, large lists.
- Policies are checked in order; the first match wins.
- A VPN policy has an ordered list of exits: the first working one carries the traffic, with failover to the next and back.
- Kill-switch: when none of a policy's exits works, its traffic is blocked. A policy can optionally be allowed to go directly instead.
- Manual pinning of an exit to a policy.
- When Detour's rules fail to load (a broken configuration, a fault at boot), the last working ones are loaded; when those fail too, optionally (`fail_closed`) the devices' internet is closed so that nothing leaves past the VPN, while the router itself stays reachable.

**Exits**

<img src="docs/promo/en/exits.png" alt="Exits in LuCI" width="640">

- WireGuard, AmneziaWG (including obfuscation) and VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC proxies on the **sing-box** or **Xray** engine (XHTTP and VLESS encryption are Xray-only).
- **TrustTunnel** (AdGuard, HTTP/2 or HTTP/3) on the official `trusttunnel_client`: `tt://` links, `.toml` configs, the server's own subscription. The `trusttunnel-client` package comes from [Detour's dependencies feed](#detours-dependencies-feed).
- Add from anything: share links, base64 lists, `wireguard://`, Amnezia `vpn://` keys, `.conf` files, sing-box/Xray JSON, Clash/Mihomo YAML.
- VPN provider subscriptions: automatic or manual server choice, traffic and expiry info, custom User-Agent and HWID. A server whose Reality short id (or spiderX) alone changed on an update keeps running as it is while it works: panels hand out another short id on each fetch, and the engine is not restarted for that.
- Exit groups: several proxy exits of one engine in one process (about 35 MB of memory saved per exit joined). The engine leaves a member that stops answering by itself, usually within one or two check intervals (30 s by default); Xray also shares the connections: in turn, the least loaded, at random.
- Chains: an exit that connects to its server through another exit (`via`), WireGuard and AmneziaWG too.
- One-click Cloudflare WARP: registration, AmneziaWG obfuscation (picked by itself when the provider cuts WARP), moving away from bad Cloudflare points of presence.
- Export an exit as a link, a `.conf` file and a QR code; a speed test with a choice of the test file (Hetzner, Cloudflare, OVH, Leaseweb, Vultr, Scaleway, Selectel or your own), the downloads at once and the length.
- "Why doesn't it work" diagnostics: the server's address blocked, DPI cutting by the server's name, any TLS cut, the exit it rides down, a stale WireGuard handshake, Detour's own kill-switch. And what may help, in one click: TLS fragmentation of the hello, connecting through another exit (up to three, the server tested through each beforehand) or directly; the change is checked for up to 45 s and put back when it did not help.

**Lists**
- Ready-made [v2fly](https://github.com/v2fly/domain-list-community) and [runetfreedom](https://github.com/runetfreedom/russia-blocked-geosite) categories, any URL or file.
- Each list belongs to a policy and is on that policy's page; a searchable category catalogue with entry counts and memory cost.
- Nightly updates; on failure the previous data is kept. So it is when a source suddenly gives a fraction of what it gave (`shrink`, 4 times fewer by default: a broken upstream build); the same answer a third time in a row is taken, and a list whose sources were changed is taken at once.
- A file on GitHub whose host is cut (raw.githubusercontent.com, jsDelivr) comes from the other hosts that serve it (jsDelivr, its Fastly mirror, raw.githubusercontent.com, the GitHub API); a host that did not answer is skipped for the rest of the run, and the list says where it came from. Downloads stay on HTTPS and a stalled one is given up after 20 s.
- Memory limits: after loading, a reserve stays free (12 % of RAM, 32 to 96 MB), and all lists together take at most half of what the reserve leaves; both can be set by hand (`lists_mem_reserve`, `lists_mem_max`). A list that does not fit is not loaded, and LuCI shows why.

**Ad blocking**

<img src="docs/promo/en/ads.png" alt="Ad blocking in LuCI" width="640">

- For every device of the network, through the router's DNS: the names of the chosen lists answer "no such name" (HaGeZi Light, Normal, Pro, AdGuard DNS filter, AdGuard Russian filter, or any list by its address: plain, hosts, dnsmasq or adblock syntax - adblock rules only as whole domains, `||x^`).
- The lists are merged into one dnsmasq file: each name once, a subdomain of a name already there left out (~76 B of dnsmasq memory a name). The lists' own exceptions (`@@||x^`), the sites allowed on the page and the hosts Detour itself needs (the exits' servers, the sources of the lists and subscriptions, the speed test, NTP, notifications, the package feeds) are never blocked, in any DNS mode.
- Updated by their own interval (every 12 h, once a day, every 3 days; checked hourly); a failed download keeps the previous version, a big list keeps a gzip snapshot on flash (the blocking works after a reboot without internet). The same memory limits as the other lists.
- Domains that are both blocked and in a policy that routes are shown: allow them, or let them be blocked.
- Statistics from the DNS answers the devices get: blocked and all requests by the hour or the day, the most blocked names with their list, by device; 30 days, on flash every 30 min.
- Not blocked: ads inside YouTube and Twitch videos and ads from the site's own domain; apps with their own encrypted DNS (the known DoH servers are closed by `doh_block`); devices that go past the router.

**Tools**

<img src="docs/promo/en/site-check.png" alt="Site check in LuCI" width="640">

- **Site check:** where an address goes now and why (which rule won, which also matched and lost), and whether it opens directly and through an exit. When the addresses in force say otherwise than the rules (an address shared with a site of another policy, as CDNs do, or not yet in the policy's set), both ways are shown, with the reason.
- **Connections:** what the devices have open right now, with the policy and the exit of each, its traffic; close one or all of a device's (they open anew by the current rules). The "Failed" tab: the sites whose connections did not work - no answer (a blocked address, a server down) or cut off at the start (the server took the connection but sent nothing to the request: DPI by the site's name) - by the way they went, with the connections that worked counted too; one click puts a site into a policy. The kernel tells every TCP connection that ends (`conntrack -E`), read every 15 s into memory: the last day (`conn_failed '0'`: off).
- **System check:** the rules in the kernel, the home networks, br_netfilter, the exits' firewall zones and NAT, DNS servers of dnsmasq past Detour's, other proxies and DNS services running, the clock, IPv6, the router's DNS, failed lists, devices asking other DNS servers - each with what to do.
- **System statistics** (Settings → System): what Detour and the programs it runs take - RAM as one bar (exit engines, DNS, its files in /tmp, the daemon, the kernel's sets and conntrack, traffic counting, the SOCKS proxy, the rest of the system) with each group's parts, flash (the components' packages, /etc/detour), the tables (conntrack, sets, the lists), the processes, and what could be done.
- **Report for support:** the state in a few lines (versions, exits, policies, DNS, lists, checks, last events), without server addresses, keys or links.
- **Devices:** home network devices, how they are connected, today's traffic, and where each device's internet goes.
- A device's **DNS log**: which names it looks up, with "through VPN", "directly" and "block" buttons.
- **Traffic:** per device and per exit, through the VPN and directly, for a day, 3, 7 and 30 days, and 12 months.

**Other**
- The router's own DNS: through a tunnel with an encrypted fallback (DoH/DoT/DoQ), or always encrypted. The names of the proxy exits' servers are looked up outside the tunnels they carry, by the encrypted servers in both modes (dnsproxy goes direct, so the engines need no tunnel to find their servers): the provider does not see which VPN servers the router asks for. So it is for the server of an exit that rides another exit too; without dnsproxy, or while the encrypted servers are silent, open DNS is used for these names only when allowed (`dns_plain_fallback`), else the names wait and the errors say why. While none of the encrypted servers answers (checked every 30 s) the router asks the provider's DNS - through the tunnel, only for those names - and goes back to them once one answers (`dns_plain_fallback '0'`: stays without DNS; then where DoH is blocked the proxy exits cannot start). The main encrypted servers are asked at once; spare ones only when none of the main ones answers. A server can take only some zones (a home or work network's names: they go to it alone, local addresses allowed, never to the provider or the other servers) or all names but some. Detour does not edit /etc/config/dhcp: dnsmasq gets `no-resolv` and its upstreams from Detour's own files in its conf-dir (`detour.conf`, `.detour.servers`), gone with the package.
- Devices' DNS: port 53 is answered by the router, DoT/DoQ (853) is refused, and, when `doh_block` is on (off by default), so is DNS over HTTPS of the known public resolvers (`/usr/share/detour/doh.txt`: their names answer "no such name", their own addresses refuse port 443; Firefox turns its DoH off by itself). A DNS server of the home network (Pi-hole on another subnet of the router) is left alone; `dns_ifs` adds interfaces such as tailscale0.
- A SOCKS5 proxy on the router for apps that take one (hev-socks5-server, a few MB of memory; else sing-box or Xray): its traffic by the policies or all through one policy, with its failover and kill-switch; only on the home networks, an optional login.
- Notifications through Telegram, ntfy (ntfy.sh or your own server) or both, 11 event types, in English or Russian, queued while the service is unreachable.
- Other programs' traffic can be left out of every policy (`bypass_user`).
- Encrypted settings backup with a restore preview and rollback.
- LuCI login protection with two-factor authentication (`luci-plugin-2fa`).
- English and Russian interface.

## How it works

```mermaid
flowchart LR
    D[Home network device] --> R{Router:<br/>nft table<br/>inet detour}
    R -- "direct policy<br/>or no policy matched" --> W[Directly via the ISP]
    R -- "block policy" --> X0[Rejected]
    R -- "VPN policy P" --> M[Mark: policy P + exit E]
    M --> T[Routing table detour_E]
    T -- "exit E is up" --> X[Tunnel E → internet]
    T -- "exit E is down" --> B[unreachable: packet dropped]
```

1. **Classification.** Each new flow from the home network is checked in the nftables table `inet detour`: exceptions first (local addresses, the tunnels' own traffic), then the policies in order.
2. **Mark.** A VPN policy marks the flow (fwmark) with the policy number and its current exit number. The mark is stored in conntrack for the whole connection.
3. **Route.** Each exit has its own routing table (`detour_<exit>` in `rt_tables`, numbered after the last table in use) with a fallback `unreachable` route. If the exit's device disappears, the kernel drops the packet — the kill-switch works even when the daemon is not running.
4. **Domains.** dnsmasq puts the answers for a policy's domains into nft sets (`nftset`). Devices' DNS queries are redirected to the router, and DoT/DoQ to other servers is blocked.
5. **IPv6.** Only IPv4 goes through tunnels. For VPN policy domains the router returns no IPv6 addresses, and IPv6 to a policy's addresses and devices is rejected, so traffic cannot leak directly over IPv6.

**Exit failover.** The `detourd` daemon checks exits with a real request (`https://1.1.1.1/cdn-cgi/trace`). An exit that is down, has just started, or sends without getting answers is checked every `probe_period` seconds (2 by default). A working idle exit is checked every `probe_idle` seconds (30 by default), and one carrying traffic and getting answers once a minute. After `fails` consecutive failures (2 by default) the exit is considered down, policies move to the next exit, and connections through the old exit are reset. When `1.1.1.1` does not answer, a second address outside Cloudflare is asked within the same time limit (`probe_second`, a list; `0`: none), so one silent address does not bring an exit down. When a check fails, the provider's line is asked too, past the exits (`line_check`, a list of addresses; `0`: never): while nothing answers there either, the policies stay on their exits and no connection is reset, and the log says whether it was the line, the server or the WARP an exit connects through. An exit higher in the list that works again gets the traffic back only after it has answered every check for `rise` seconds (60 by default; one failure meanwhile starts the wait anew), so an exit that keeps failing and coming back does not drag the traffic each time. Going back resets nothing: open connections end on the exit they are on, new ones take the exit above. With every exit down, the first one that works is taken at once. A policy with `failback 'stay'` stays on the exit in use while it works. A policy with `balance '1'` uses all of its working exits at once: a hash of `balance_key` (the device and the site by default; the site, the device, or every connection) picks one of 256 buckets, and the buckets are given to the exits by their weights (`exit_weight`) with rendezvous hashing - so when an exit fails only its share moves to the others (its connections are reset), and when it works again it takes exactly that share back; a connection keeps its exit to its end; a pinned exit takes everything. With `balance_adapt '1'` the weights follow the speed: each exit's share is the most it has been seen to carry lately (its device's counters every 5 s, and the speed tests - every `balance_test` minutes if set; the highest moment fades by half in 12 h) times its `exit_weight`. Not what it carries now, which would hand the busy exit ever more. The shares move at most every `adapt_hold` seconds (300) and only by 10 points or more, only new connections take the new split, and each exit keeps at least a tenth. The Overview's "Exits" tab charts each exit's checks (delay, failures) over 10 minutes, an hour, 6 hours, a day, 7 or 30 days, opening on the exit in use, and for a WireGuard or AmneziaWG exit shows its last handshake; the "exit down" message says whether the server answers the handshake.

**Changes reach open connections.** A connection keeps the way it got when it opened, so when the rules change, the connections they concern are reset and reconnect by the new rules within seconds — no reboot is needed. This happens to direct connections to addresses, devices, sources, networks and ports that come under a policy, and to a policy's connections when something leaves it or the policy is removed or switched off. A site added to a policy is looked up at once, so its addresses are in the policy before the devices ask again, and its direct connections are reset. When a list update brings in other addresses (a new list, the nightly download), the direct connections of the home networks are reset. A device that keeps an address in its own DNS cache, or a browser with secure DNS (DoH), only reaches the policy for a site once it asks the router again.

**Resilience.**
- Routing rules come up early at boot (the `detour-fw` service, before dnsmasq), without the daemon.
- Rules are reloaded in place, without deleting the table: there is no window for a leak.
- Domain and list sets are saved and restored across reboots.
- procd restarts a crashed daemon; a cron watchdog restarts a hung one, at most 3 times an hour (a daemon that hangs again after each start needs a look, not more restarts; the system log says so).
- An invalid configuration item is dropped and shown in LuCI while the rest keeps working. If the ruleset fails to load as a whole, the last working one stays.

## Requirements

- **OpenWrt 25.12 or a snapshot** with the `apk` package manager. `opkg`-based releases (24.10 and older) are not supported.
- `nftables` (fw4), and `dnsmasq-full` instead of the stock `dnsmasq`.
- Free space: about 1 MB for Detour and LuCI; the sing-box and Xray engines take 10–30 MB each ([extroot](https://openwrt.org/docs/guide-user/additional-software/extroot_configuration) helps when space is short).

| Package | Needed | For |
|---|---|---|
| `detour` | always | Routing, daemon, command line. |
| `luci-app-detour` | for the web interface | LuCI pages. |
| `sing-box` | for proxy exits and subscriptions | Proxy engine. |
| `xray-core` | for Xray exits and subscriptions | Second engine (XHTTP, Xray configs, `vpn://` keys). |
| `trusttunnel-client` | for TrustTunnel exits | The official TrustTunnel client (AdGuard). Not in the OpenWrt repositories: from [Detour's dependencies feed](#detours-dependencies-feed). |
| `kmod-amneziawg`, `amneziawg-tools` | for AmneziaWG and WARP obfuscation | Kernel module and tools. |
| `dnsproxy` | only for encrypted DNS | DoH/DoT/DoQ resolver. DNS through the tunnel works on dnsmasq alone; dnsproxy only encrypts its fallback while the exits are down. |
| `ucode-mod-zlib` | for `vpn://` keys | Key decompression. |
| `qrencode` | for QR codes | QR code in "Share". |
| `tcpdump-mini` | for the DNS log and the site names of Connections | Capturing a device's DNS queries; the names behind the addresses on the Connections page: the DNS answers the devices get, read all the time into memory (`conn_names 'page'`: only while the page is open, `'off'`: never); the ad blocking statistics (read while blocking is on, whatever `conn_names` says). |
| `luci-plugin-2fa` | optional | Two-factor LuCI login. |

### Detour's dependencies feed

Packages a firmware's repositories may lack - `sing-box`, `xray-core`, `dnsproxy`, `trusttunnel-client`, `amneziawg-tools` - are in a separate feed for every OpenWrt architecture: [detour-dependencies-feed](https://github.com/B1ays/detour-dependencies-feed). Detour does not add it by itself. In **Components** (or where a page needs a component) a package the firmware does not have gets **Install from Detour's feed…**: after a warning that these are the project's own builds, not OpenWrt's, Detour adds the feed of the router's CPU and installs the package. The firmware's own packages come first: `sing-box`, `xray-core` and `dnsproxy` there are OpenWrt 25.12's versions with a lower release number, so where the firmware has them, apk keeps its own. The feed has no `kmod-amneziawg`: a kernel module must match the firmware's kernel. Another site for the feed: `uci set detour.main.deps_feed=<url>`.

**The AmneziaWG kernel module.** On an official OpenWrt release (25.12 and newer) whose repositories lack `kmod-amneziawg`, **Components** offers **Install from the AmneziaWG feed…**: the third-party [awg-openwrt](https://github.com/Slava-Shchipunov/awg-openwrt) feed, built with the official SDK for every release, target and subtarget. After a warning (a third-party project, its signing key is added, the feed fits this release only) Detour checks that the feed has this release and target, adds its key and the feed and installs `kmod-amneziawg` and `amneziawg-tools`. After a firmware upgrade the feed's address names the old release: **Components** says so and offers **Move the feed to this firmware…**. Snapshots and vendor firmware are not served: their kernel module comes with the firmware. Another site: `uci set detour.main.awg_feed=<url>`.

## Installation

### Quick install

On the router, over SSH:

```sh
wget -qO- https://b1ays.github.io/detour/install.sh | sh
```

The script adds the Detour feed and its signing key, replaces `dnsmasq` with `dnsmasq-full` (for the swap the router asks the provider's DNS servers directly, since it has no DNS of its own while dnsmasq is away) and installs `detour` and `luci-app-detour`. Run it again to upgrade. `DETOUR_NO_LUCI=1` installs without the web interface.

Back to an earlier release (when a new one went wrong): `DETOUR_VERSION` takes that release's packages and its signed index from the GitHub release, and apk keeps that version until the script runs again without it.

```sh
wget -qO- https://b1ays.github.io/detour/install.sh | DETOUR_VERSION=0.5.1 sh
```

### By hand

```sh
wget -O /etc/apk/keys/detour.pem https://b1ays.github.io/detour/detour.pem
echo https://b1ays.github.io/detour/packages.adb >> /etc/apk/repositories.d/customfeeds.list
apk update
apk del dnsmasq && apk add dnsmasq-full    # skip if dnsmasq-full is installed
apk add detour luci-app-detour
```

While `dnsmasq` is removed the router cannot resolve names: if `apk add dnsmasq-full` fails, point `/tmp/resolv.conf` at your provider's DNS servers for the swap (as the install script does).

Every release is also on the [releases page](../../releases): the packages, the index and the key, for installing without the feed.

### Upgrade

Upgrade **only by naming the packages**, otherwise `apk upgrade` also upgrades every system package:

```sh
apk upgrade detour luci-app-detour
```

On install and upgrade the package scripts set up cron jobs, reload the rules in place and restart the daemon. Removal (`apk del detour luci-app-detour`) takes away the table, rules and routes.

## Configuration

### Web interface

**Services → Detour**:

| Page | What it has |
|---|---|
| **Overview** | The setup wizard while nothing is set up (an exit from a subscription or a link → services as tiles: everything blocked in Russia, YouTube, Telegram, Discord, Meta, X, AI services → the router's DNS → a review; it makes one policy «Through VPN»; run again from the «Setup wizard» button it adds to it). VPN switch, external address directly and through the exits (hidden until the eye is clicked; an exit whose name says another country than it comes out in is pointed out), configuration errors, the system check (with a link to Settings → System); a chart in the modes «Speed» (now: all the traffic, directly, or one exit), «Traffic» (a period: today ... 12 months) and «Exits» (the exits' checks); traffic by exit, state of the exits (the active first), event log. |
| **Routing** | Policies in check order: each with its state, type, what it holds and what it does now (the exit in use, no exit working, a list that did not update), then «Everything else» - what goes directly. One «Add policy» button, its type chosen in the dialog; the order by dragging the ☰ handle (mouse, finger or keyboard) or with the arrows. Memory for lists; lists whose policy is gone. Last, the site check: where an address goes now and why - and, when the rules say otherwise, where by the rules and why they differ - and whether it opens. |
| **A policy's page** (`…/policies/<name>`) | Its settings (name, exits with their state and delay - reordered by dragging, pinning an exit, what happens when they fail), what goes through it (sites, addresses, ports as tags, or a text box for many at once; devices, networks) and its lists: ready-made categories, the catalogue, any URL or file. Applied with the page's own buttons; leaving with changes not saved is asked. |
| **Exits** | Exits, exit groups and subscriptions: check with diagnostics and a one-click fix, speed, export, editing. Adding through one field: a subscription address, a link, a key, a config or a file; WARP registration. |
| **Ads** | Ad blocking: the switch and a pause, the statistics (blocked requests by the hour or the day, the most blocked names, the devices), the lists (a catalogue, own lists, memory, the update interval), the allowed sites (as tags or a text box), the hosts Detour keeps out of the lists, the matches with the policies. |
| **Devices** | Home network devices, how much they downloaded and uploaded in the period chosen, where their internet goes, DNS log. |
| **Connections** | The open connections of the home network (updated in place every 5 s): device, where to, policy and exit, traffic; close one or all of a device's. "Failed": the sites that did not open (no answer, cut off at the start), into a policy in one click. |
| **Settings** | A screen of tiles, each opening its own page: «Routing» (exit checks, switching between exits, speed test, Detour rules), «DNS», «SOCKS5 proxy», «Notifications» (Telegram, ntfy), «Maintenance» (logs, traffic statistics, backup), «System» and «Components» (below). |
| ↳ **System** | What Detour and the programs it runs take: memory (one bar for the whole RAM, each group's parts below), flash, the tables (conntrack, sets, the lists), the processes (running for, CPU time), and what could be done. |
| ↳ **Components** | The packages Detour uses (sing-box, Xray, TrustTunnel, AmneziaWG, dnsproxy ...): install, update, remove - only these, never the rest of the firmware. Where a page needs one that is missing, it offers to install it. |

Access is split into two ACL groups: `luci-app-detour` grants only viewing the state (Overview), `luci-app-detour-admin` grants the settings (including keys and tokens), the DNS log, backups and every action.

### `/etc/config/detour`

LuCI usually edits it, but the format is plain UCI:

```
config main 'main'
	option enabled '1'            # master switch: 0 = everything goes directly
	option lan_dev 'br-lan'       # home network devices, space-separated: 'br-lan awgsrv' takes the clients of a VPN server on the router too
	option probe_period '2'       # check of an exit that is down, seconds
	option probe_idle '30'        # check of a working idle exit, seconds
	option fails '2'              # this many failures in a row = exit down
	option rise '60'              # back to an exit higher in the list after this many seconds of good checks (0 = at once)
	option probe_timeout '8'      # wait for a check's answer, seconds (2..30)
	option alert_hold '10'        # "exit not responding" is sent if it lasts this long, seconds
	option speed_url 'http://…/1GB.bin' # "Speed": the file downloaded, 4 at once for 10 s (default: Hetzner over HTTP, else Cloudflare)
	option lists_mem_max '300'    # memory cap for all lists, MB (default half of what the reserve leaves)
	option lists_mem_reserve '150' # memory kept free after loading lists, MB (default 12 % of RAM, 32 to 96)
	option dns 'tunnel'           # router DNS: off | tunnel | encrypted
	option dns_policy 'vpn'       # policy carrying the router's DNS (tunnel mode)
	option force_dns '1'          # devices' DNS to the router, 853 refused (default: while a policy has sites or domain lists)
	option doh_block '1'          # DoH of the public resolvers refused (default: off)
	list dns_ifs 'tailscale0'     # intercept DNS on these interfaces too (zt* = every name starting so)
	option dns_plain_fallback '1' # the encrypted servers all silent: the provider's DNS meanwhile (0 = stay without DNS)
	option dns_provider 'quad9'   # encrypted resolver: adguard | cloudflare | google | quad9 | opendns | yandex; none = list dns_fallback
	option dns_proto 'tls'        # its protocol: https | tls | quic | dnscrypt (those it has; default its first)
	list dns_fallback 'quic://dns.adguard-dns.com'  # without a provider: your own addresses (quic/tls/https/sdns)
	list dns_backup 'quad9'       # a server asked only when no main one answers (a provider id, or an own address)
	list dns_zones 'tls://dns.corp.example only corp.example'  # <server> only|except <zone>...: zones it alone takes / never gets
	option traffic_save '60'      # traffic statistics to flash every this many minutes (5..1440, default 30; always on a restart)
	option engine_mem '64'        # soft memory limit of each sing-box / Xray engine, MiB (default an eighth of the RAM, at least 40; 0 = none)
	option fw_mask '0x00ffff00'   # packet mark bits (policy + exit); change when pbr or mwan3 uses them
	list bypass_user 'myapp'      # system users whose traffic no policy takes (other packages add their own)

# WireGuard exit: the tunnel itself is in /etc/config/network (interface wg_pl)
config exit 'pl'
	option id '1'                 # 1..250, unique; part of the packet mark
	option iface 'wg_pl'
	option label 'Poland'
	option probe 'https://1.1.1.1/cdn-cgi/trace'   # URL or IP to check

# proxy exit: an engine and an exit sharing one device
config engine 'vl_eng'
	option type 'singbox'         # singbox | xray
	option device 'vltun'
	option outbound '/etc/detour/engines/vl.json'
	option via 'pl'               # optional: connect to the server through exit pl
config exit 'vl'
	option id '2'
	option device 'vltun'
	option label 'VLESS'
	option probe 'https://1.1.1.1/cdn-cgi/trace'

config policy 'direct'            # "Directly": never through a tunnel
	option id '3'
	option action 'direct'
	option label 'Directly'
	list domain 'example.org'

config policy 'vpn'
	option id '1'
	option label 'VPN'
	list exit 'pl'                # in order: pl first, vl if it fails
	list exit 'vl'
	list domain 'youtube.com'     # with subdomains
	list dst '91.108.4.0/22'      # addresses and subnets
	list device 'aa:bb:cc:dd:ee:ff'   # all traffic of a device
	list src '192.168.1.50'       # a device by its address (or a subnet; behind another router)
	list network 'guest'          # all devices of a network of the router
	list port 'udp/443'           # 443 = TCP and UDP; tcp/6000-6100 = a range
	option on_down 'direct'       # when every exit is down: directly (default: block)
	option failback 'stay'        # an exit above works again: stay on the current one (default: go back, see rise)
	option balance '1'            # all working exits at once, split by their weights (default: in order)
	option balance_key 'src_dst'  # what decides the exit: src_dst (device + site, default) | dst | src | conn
	list exit_weight 'pl=3'       # the share of an exit when split (1..10, default 1)
	option balance_adapt '1'      # the shares follow the speed the exits have shown (times exit_weight)
	option balance_test '720'     # with balance_adapt: a speed test through each exit every N minutes (0: never; up to 1 GB a test)
	option ipv6_block '1'         # refuse all IPv6 of the network from this policy on (IPv6 is not tunnelled)

config policy 'block'             # "Block"
	option id '4'
	option action 'block'
	option label 'Block'
	list domain 'ads.example.com' # answered "no such name"

config policy 'ads'               # ad blocking (the "Ads" page makes it; hidden on the Routing page)
	option id '5'
	option action 'block'
	option ads '1'
	list allow 'clck.ru'          # never blocked, with subdomains
	list keep 'ads.x.com'         # a match with a policy the owner let be blocked (not shown again)

config list 'ads_hl'
	option policy 'ads'
	list url 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt'
	option kind 'domain'
	option every '24'             # hours: updated by its own interval (lists-update --due, hourly), not at night

config list 'yt'
	option policy 'vpn'
	list url 'v2fly:youtube'      # a v2fly category, a URL, or several (address lists: IPv4 and IPv6)
	option label 'YouTube'
	option min_lines '10'         # fewer entries = the update failed
	option shrink '4'             # this many times fewer entries than before = refused twice (0 = never; main.lists_shrink for all)

config subscription 'prov'
	option url 'https://…'        # a secret: never logged
	option user_agent 'Happ/4.8.14' # optional; none: v2rayNG, v2rayN, Happ, Hiddify, sing-box tried in turn, the one that got servers first next time
	option hwid 'auto'            # optional x-hwid (panels that count devices); auto: from the router's MAC and model, with its model and OpenWrt version
	list country 'DE'             # only servers of these countries (a flag in the name, or a code at its start)
	list exclude_country 'RU'     # not these
	list exclude 'test'           # not servers whose name has this word (any case)
	option interval '12'          # hours; default: as the provider advises, else 24
	option via 'pl'               # optional
	option engine 'xray'          # singbox (default) | xray: what runs the servers

config socks 'socks'            # the SOCKS5 proxy: on the IPv4 addresses of lan_dev, as user dtsocks
	option enabled '1'
	option port '1080'            # 1024..65535
	option username 'me'          # optional, with password
	option password '…'           # a secret: in a config file of mode 600, never on a command line
	option policy 'vpn'           # optional: all its traffic through this policy; without - by the policies

config notify 'notify'
	option enabled '1'
	option telegram '1'           # on unless '0'; ntfy and Telegram can be on together
	option ntfy '1'
	option tg_token '…'
	option tg_chat '123456'
	# ntfy: option ntfy_topic 'detour-…' (a secret: anyone who knows it reads it on ntfy.sh);
	#       option ntfy_url 'https://ntfy.example.org' (default https://ntfy.sh); option ntfy_token 'tk_…'
	list event 'exit_down'        # exit_down exit_up switch all_down boot wan list_fail sub_fail sub_expire update dns
```

A direct policy placed first works as "always direct"; placed below a VPN policy it is only an exception for what that policy did not take. A policy left without a single valid exit stays in force and blocks its traffic.

## Command line

```sh
detour status                     # state: exits, policies, events (JSON)
detour reload                     # re-read the settings
detour check                      # validate the settings without applying
detour render                     # show the nft table that would be built
detour pin <policy> <exit>        # pin an exit
detour unpin <policy>             # unpin

detour exit-parse <file>          # what a link / key / config holds (no secrets)
detour exit-add <file> <0,2|-> <name> [via|-] [label]
detour exit-export <exit>         # link or .conf and a QR code
detour exit-set-via <exit> <other|->
detour exit-info
detour exit-remove <exit>
detour exit-pick <exit> <key|->   # subscription server or group member (- = automatic)
detour group-create <name> <label|-> <strategy|-> <interval|-> <exit>...  # an exit group
detour group-add <group> <exit> | group-ungroup <member> | group-drop <member>
detour group-dissolve <group> | group-set <group> <strategy|-> <interval|-> [on|off]

detour sub-update [name]          # update a subscription (all without a name)
detour sub-select <exit> '<json>' # a subscription's servers turned off: a JSON list of their keys ([] = all on)
detour lists-update [name]        # update lists
detour lists-mem                  # list memory (JSON)
detour warp-register <name> [awg=1]
detour warp-pick <name>
detour warp-unregister <name>

detour backup <file> <password file>
detour restore <file> <password file> [--apply]

detour fw-start | fw-stop
detour purge                      # remove every trace of Detour from nft, ip rule, routes
```

The daemon is also available over ubus: `ubus call detour status`.

## Architecture

### Repository layout

```
├─ packages/
│  ├─ detour/              core: routing, daemon, command line
│  ├─ luci-app-detour/     web interface, access rights, translation
│  ├─ xray-core/           Xray for firmware without it in the repositories
│  ├─ dnsproxy/            dnsproxy for firmware without it in the repositories
│  └─ trusttunnel-client/  the TrustTunnel client for TrustTunnel exits
├─ tools/                  feed build, translation, category catalogue, the release page
├─ tests/
│  ├─ lab/                 acceptance tests (run on a test router)
│  └─ stub/                stubs of external services
├─ .github/workflows/      checks on every push, releases by tag
└─ install.sh              the quick install script
```

`packages/<name>/root/` holds the files exactly as they land on the router; `control` has the package name, version and dependencies; `scripts/` the install and removal scripts.

### Components on the router

| Component | Purpose |
|---|---|
| `/etc/init.d/detour-fw` | Early start: the `inet detour` table, `ip rule`, routing tables. |
| `/etc/init.d/detour` | The `detourd` daemon, sing-box/Xray engines, `dnsproxy`. |
| `/usr/sbin/detourd` | Daemon: exit checks, exit choice, events, notifications, the `detour` ubus object. Long actions run in the background without stopping the checks. |
| `/usr/sbin/detour` | Command line. |
| `/usr/libexec/detour/` | `fw` (routing only), `lists-update`, `sub-update`, `site-explain`, `watchdog`, `warp-i1`. |
| `/usr/share/ucode/detour/` | ucode modules: settings (`core`), nft table (`nft`), routes (`net`), DNS (`dns`), engines (`engines`), links (`links`), WireGuard (`wgconf`), subscriptions (`subs`), WARP (`warp`, `warppick`), lists and memory (`listmem`), devices, traffic, site check, backups, notifications, login protection. |

Cron jobs: the daemon watchdog every 2 minutes, list updates nightly, subscription updates hourly (each on its own schedule).

### Data storage

| Path | Contents | Survives reboot |
|---|---|---|
| `/etc/config/detour` | All settings (UCI). | yes, and sysupgrade |
| `/etc/detour/` | Proxy exit configs, WARP registrations, list snapshots, traffic history, ad blocking statistics, the settings saved before a restore. | yes, and sysupgrade |
| `/tmp/detour/` | Live state, list data, generated engine configs, notification queue. | no |

Secrets (keys, passwords, the bot token, subscription URLs) are stored in files with mode 600 and never appear on process command lines, in the log or on LuCI pages.

### Marks and tables

```
packet mark        0x00EEPP00    EE = exit number, PP = policy number (main.fw_mask moves them)
ct mark            the same          a flow is classified once; PP = 0xff: "decided: directly"
0x10000000                       the tunnels' own traffic (never classified)
routing table      detour_<exit>    in rt_tables, numbered after the last table in use
ip rule priority   free ones from 11001, a rule per exit looking up its table
```

Only Detour's own rules and tables (by the `detour_` names) are ever changed or removed.

## Building from source

Linux or WSL is required; the OpenWrt SDK is not.

```sh
sh tools/build-feed.sh
```

The result is in `feed/`: the signed index `packages.adb`, the `*.apk` packages and the public key `detour-dev.pem`. The private signing key is kept outside the repository (its path is set by the `KEY` variable) and is created on the first build. `PKGS="detour luci-app-detour"` builds only those packages.

- A package's version comes from its `control` (`version=0.1.0-rN`).
- The build first runs `tools/check-ui.sh` on the LuCI pages: a page gets its data by name (`pdata.all({ status: … })` from `detour/data.js`), never by position (`data[1]`, `Promise.all`), and its syntax is checked where node is installed.
- `xray-core`, `dnsproxy` and `trusttunnel-client` download the official release of the version in `control` at build time and verify its SHA-256. Archives are cached in `build/`; binaries are not stored in git.
- Translations are built from `po/*/*.po`, which needs `po2lmo` (built once by `tools/build-po2lmo.sh`).
- The geo category catalogue is rebuilt with `python tools/geo-catalog.py packages/luci-app-detour/root/www/luci-static/resources/detour/geo-catalog.json`.

### Releases

GitHub Actions checks every push (`.github/workflows/ci.yml`: shell and JavaScript syntax, translations in sync, a test build, and the rules made from the sample configurations of `tests/render/` in an OpenWrt container: `detour check`, `detour render`, `nft -c`, and what each `.expect` says must and must not be in them; `sh tests/render/run.sh` runs them on a router too). A tag `v<version>` publishes a release (`release.yml`): the packages get that version (`v0.2.0` → `0.2.0-r1`), are signed with the release key, the feed with `install.sh` and a page goes to GitHub Pages, the same files to a GitHub release.

Once per repository:

1. A release key (keep the private one safe, it signs everything routers install):
   ```sh
   openssl ecparam -name prime256v1 -genkey -noout -out detour-release.key
   ```
2. **Settings → Secrets and variables → Actions → New repository secret**: `APK_SIGNING_KEY`, the contents of `detour-release.key`.
3. **Settings → Pages → Source: GitHub Actions**.

A mirror of the feed on your own server (optional): every release also goes there by rsync over SSH, with its own
`install.sh` and page naming the mirror; the packages, the index and the key are the same. In **Settings → Secrets
and variables → Actions**:
- variables `MIRROR_URL` (the address routers use, `https://feed.example.org/detour`), `MIRROR_TARGET`
  (`deploy@feed.example.org:.` with `rrsync`, below; without it the full path,
  `deploy@feed.example.org:/var/www/detour`), `MIRROR_PORT` if SSH is not on 22;
- secrets `MIRROR_SSH_KEY` (a private key of its own: `ssh-keygen -t ed25519 -N "" -f detour-mirror`) and
  `MIRROR_KNOWN_HOSTS` (the output of `ssh-keyscan -p PORT feed.example.org`, compared with the server's
  fingerprint).

The server needs `rsync` and plain static HTTPS for that directory; the directory holds the feed only - every
release deletes there what the feed does not have. The packages go up first, then the index, the old packages are
removed last: a router never gets an index naming a package not there yet.

A user that can only rsync into that directory (Debian/Ubuntu; `rrsync` comes with rsync: `/usr/bin/rrsync`, or
the `rsync-rrsync` package, or `rpm -ql rsync | grep rrsync`):

```sh
useradd --system --create-home --shell /bin/sh deploy
install -d -o deploy -g deploy -m 755 /var/www/detour
install -d -o deploy -g deploy -m 700 /home/deploy/.ssh
```

`/home/deploy/.ssh/authorized_keys` (owner `deploy`, mode 600), one line with `detour-mirror.pub`:

```
restrict,command="/usr/bin/rrsync /var/www/detour" ssh-ed25519 AAAA... detour-mirror
```

`restrict` takes away the terminal and forwarding, `command=` turns whatever the client asks for into rsync locked
in `/var/www/detour` - paths count from there, hence `MIRROR_TARGET` ending in `:.`. With SELinux (CentOS, Rocky,
Alma) fix the labels afterwards, or sshd does not read the key: `restorecon -Rv /home/deploy/.ssh /var/www/detour`.

A release:

```sh
git tag v0.2.0 && git push origin v0.2.0
```

### Interface translation

As in LuCI (gettext): interface strings are written in English inside `_('…')` / `N_(n, '…', '…')`; `packages/luci-app-detour/po/templates/detour.pot` is the template made from the code, and `po/<lang>/detour.po` is the translation - edit it by hand, in Poedit or in Weblate. A new language is a new `po/<lang>/detour.po` with `Language` and `Plural-Forms` in its header. After a change in the strings:

```sh
python tools/i18n.py packages/luci-app-detour
```

The command makes the template anew and brings every `.po` in line with it (like `msgmerge`: a new message comes in with an empty `msgstr`, one the code no longer has goes, translations and translators' comments stay). It fails while a Russian message is untranslated or a translation's placeholders (`%s`, `%d`) differ from the English; other languages may have gaps, shown in English. The build compiles each `.po` into `detour.<lang>.lmo`. The texts of the notifications are a dictionary in `tools/i18n.py` (`RU_NOTIFY`) -> `packages/detour/root/usr/share/detour/i18n/ru.json`. The language of the notifications is set in **Settings → Notifications** (by default, the language of LuCI).

## Testing

Acceptance tests are shell scripts in `tests/lab/` that run on a test OpenWrt router (for example a QEMU virtual machine) with a client in the home network and test exit servers. External services are replaced by the stubs in `tests/stub/`:

```sh
python -m http.server 8765               # from the repository root: feed and tests for the test router
python -I tests/stub/tg_stub.py 8766     # Telegram Bot API and ntfy
python -I tests/stub/warp_stub.py 8767   # WARP API
python -I tests/stub/sub_stub.py 8768    # subscription provider
```

On the test router:

```sh
lab tests/lab/t2-routing.sh   # one test
lab tests/lab/all.sh          # the whole suite
```

t47-adapt also wants a big file to download on the PC: `dd if=/dev/urandom of=build/lab/big.bin bs=1M count=60` (`build/` is not in git).

Each test prints `ok …` or `FAIL …` and ends with `RESULT: PASS|FAIL`. The suite covers routing and the kill-switch, DNS, engines and links, WARP, subscriptions, lists and memory limits, all kinds of policies, backups, LuCI actions and access rights, traffic accounting, devices, installation and removal.

## Troubleshooting

```sh
detour status | less                          # what the daemon thinks
logread -e detour | tail -50                  # log
nft list table inet detour                    # rules
ip rule | grep detour_                        # table selection rules
ip route show table detour_pl                 # route of exit pl
ubus call detour exit_check '{"name":"pl"}'   # a real request through an exit
cat /tmp/detour/engines.err                   # engine errors
```

| Symptom | What to check |
|---|---|
| A site in a policy does not open | Whether the exit works ("Check" on the Exits page). If every exit of the policy is down, that is the kill-switch. |
| An exit does not work | "Check" on the Exits page: on a failure Detour names the cause and offers a one-click fix; `ubus call detour exit_diag '{"name":"<exit>"}'`. |
| A site goes directly although it should go through the VPN | The device uses DNS bypassing the router (DoH of a resolver that is not in doh.txt, or doh_block off): turn it off or add the site's addresses. Site check helps. |
| A proxy exit does not come up | `cat /tmp/detour/engines.err`, `sing-box check -c /tmp/detour/engines/<name>.json`. |
| A subscription does not update | Its card on the Exits page or `cat /tmp/detour/subs/<name>.status`. |
| No notifications | Settings → test message; `notify_queued` in `detour status`. |
| Configuration errors | Overview or `detour check`. |

## Limitations

- Only IPv4 goes through tunnels; IPv6 for policy traffic is rejected.
- Hardware flow offloading has not been tested. With software offloading, connections that fall under new rules are reset so they cannot bypass the tunnel.
- No schedules or remote access to the home network through the VPN.
- Devices' DNS over HTTPS to a resolver that is not in doh.txt (a private one, a CDN address) bypasses domain rules; DoT/DoQ is refused. The public resolvers' addresses refuse HTTPS to the home network altogether (https://1.1.1.1 too), and a device in strict "secure DNS" mode loses its DNS: switch doh_block off for it.

## License

The `detour` and `luci-app-detour` packages are released under the [MIT license](LICENSE). The `xray-core` (MPL-2.0), `dnsproxy` (Apache-2.0) and `trusttunnel-client` (Apache-2.0) packages contain third-party software under their own licenses.
