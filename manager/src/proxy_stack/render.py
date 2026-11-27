"""Pure renderers: never read state or perform network requests."""
import base64
import json
from urllib.parse import quote, urlencode

from . import access, chains
from .model import POLICY, SOURCES, Settings, groups, subscription_endpoint
from .routes import (
    ASSET_PATTERN,
    PUBLIC_PATTERN,
    RULE_NAMES,
    UNIVERSAL_PATTERN,
    UNIVERSAL_QUERY_ALLOWED,
    UNIVERSAL_QUERY_CLASH,
    UNIVERSAL_UA_CLASH,
    caddy_rewrites,
    canonical_path,
)

DOMESTIC_DOH = ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"]
OVERSEAS_DOH = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]


def mihomo_dns(settings, endpoints):
    addresses = list(dict.fromkeys([settings.domain] + [e.domain for e in endpoints]))
    # Exact hub/node names must precede source policies, including proxy, so
    # resolving the subscription and proxy transport cannot recurse via VPS.
    policy = {endpoint.domain: DOMESTIC_DOH for endpoint in [settings, *endpoints] if not endpoint.ip}
    policy.update({"rule-set:private,direct,apple,icloud": DOMESTIC_DOH,
                   "+.cn": DOMESTIC_DOH, "rule-set:proxy": OVERSEAS_DOH})
    return {"enable": True, "ipv6": False, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": ["*.lan", "*.local", "localhost", "+.msftconnecttest.com", "+.msftncsi.com"] + addresses,
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": DOMESTIC_DOH, "proxy-server-nameserver": DOMESTIC_DOH,
            "respect-rules": True, "nameserver-policy": policy}


def encoded(value):
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


def yaml_payload(entries):
    """Emit standard YAML block-sequence payload for Mihomo rule-providers."""
    items = list(entries)
    if not items:
        return "payload: []\n"
    lines = ["payload:\n"]
    for entry in items:
        if not isinstance(entry, str) or not entry.isprintable():
            raise ValueError("invalid YAML payload entry")
        lines.append("  - '" + entry.replace("'", "''") + "'\n")
    return "".join(lines)


def xray(state):
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "0.0.0.0", "port": 10000, "protocol": "vless",
                      "settings": {"clients": [{"id": user["uuid"]} for user in state["users"].values()], "decryption": "none"},
                      "streamSettings": {"network": "ws", "wsSettings": {"path": state["ws_path"]}}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    }
    routes = state.get('chains', [])
    if routes:
        chains.validate_routes(routes)
        clients = config['inbounds'][0]['settings']['clients']
        direct = []
        for client in clients:
            client['email'] = client['id'] + '@direct'
            direct.append(client['email'])
        config['inbounds'][0]['tag'] = 'managed'
        routing = [{'type': 'field', 'user': direct, 'outboundTag': 'direct'}] if direct else []
        for route in routes:
            endpoint = Settings(route['exit']['domain'], 'Exit', port=route['exit']['port'])
            route_users = route['users'] if 'users' in route else [user['uuid'] for user in state['users'].values()]
            for user_uuid in route_users:
                ident = chains.credential(user_uuid, route['id'])
                email = ident + '@chain'
                clients.append({'id': ident, 'email': email})
                config['outbounds'].append({
                    'tag': ident, 'protocol': 'vless',
                    'settings': {'vnext': [{'address': endpoint.domain, 'port': endpoint.port,
                                           'users': [{'id': user_uuid, 'encryption': 'none'}]}]},
                    'streamSettings': {'network': 'ws', 'security': 'tls',
                                       'tlsSettings': {'serverName': endpoint.domain, 'allowInsecure': False},
                                       'wsSettings': {'path': route['exit']['ws_path'], 'headers': {'Host': endpoint.host}}}})
                routing.append({'type': 'field', 'user': [email], 'outboundTag': ident})
        config['outbounds'].append({'protocol': 'blackhole', 'tag': 'reject'})
        routing.append({'type': 'field', 'inboundTag': ['managed'], 'outboundTag': 'reject'})
        config['routing'] = {'rules': routing}
    return encoded(config)


def _profile_interval_hours(settings):
    return str(max(1, settings.interval // 3600))


def _caddy_asset_handler(settings):
    hours = _profile_interval_hours(settings)
    return f"""        root * /srv/public/current
        route {{
{caddy_rewrites()}        header Cache-Control "no-store"
        header X-Content-Type-Options "nosniff"
        header Referrer-Policy "no-referrer"
        @yaml path *.yaml
        header @yaml Content-Type "application/yaml; charset=utf-8"
        @text path *.txt *.conf *.list
        header @text Content-Type "text/plain; charset=utf-8"
        @clash_sub path /sub/*/clash.yaml
        header @clash_sub profile-update-interval "{hours}"
        header @clash_sub Content-Disposition `attachment; filename="proxy-stack.yaml"`
        @base64_sub path /sub/*/base64.txt
        header @base64_sub profile-update-interval "{hours}"
        header @base64_sub Content-Disposition `attachment; filename="proxy-stack"`
        file_server
        }}
"""


def _caddy_universal_matcher():
    return f"""    @universal {{
        method GET HEAD
        path_regexp universal {UNIVERSAL_PATTERN}
        expression `!{{http.request.orig_uri}}.contains("?") || {{http.request.uri.query}}.matches("{UNIVERSAL_QUERY_ALLOWED}")`
    }}"""


def _caddy_universal_branch(target_file, content_type, filename, hours):
    return f"""            route {{
                rewrite * /sub/{{re.universal.1}}/{target_file}
                header Cache-Control "no-store"
                header X-Content-Type-Options "nosniff"
                header Referrer-Policy "no-referrer"
                header Vary "User-Agent"
                header Content-Type "{content_type}"
                header profile-update-interval "{hours}"
                header Content-Disposition `attachment; filename="{filename}"`
                file_server
            }}"""


def _caddy_universal_handler(settings):
    hours = _profile_interval_hours(settings)
    clash_branch = _caddy_universal_branch("clash.yaml", "application/yaml; charset=utf-8", "proxy-stack.yaml", hours)
    base64_branch = _caddy_universal_branch("base64.txt", "text/plain; charset=utf-8", "proxy-stack", hours)
    return f"""        root * /srv/public/current
        @u_target_clash expression `{{http.request.uri.query}}.matches("{UNIVERSAL_QUERY_CLASH}")`
        @u_ua_clash {{
            expression `!{{http.request.orig_uri}}.contains("?")`
            header_regexp User-Agent {UNIVERSAL_UA_CLASH}
        }}
        handle @u_target_clash {{
{clash_branch}
        }}
        handle @u_ua_clash {{
{clash_branch}
        }}
        handle {{
{base64_branch}
        }}
"""


def caddy(settings, state, external=False):
    site = ":8080" if external else settings.host + ":" + str(settings.port)
    global_options = "{\n    admin off\n    log default {\n        exclude http.log.access http.log.error\n    }\n"
    if settings.email:
        global_options += "    email " + settings.email + "\n"
    if settings.ip and not external:
        global_options += "    default_sni " + settings.domain + "\n"
    global_options += "}\n"
    result = global_options + f"""
{site} {{
{ip_tls(settings) if not external else ""}    @unsafe expression `{{http.request.orig_uri}}.contains("%") || {{http.request.orig_uri}}.contains("..") || {{http.request.orig_uri}}.contains("//") || {{http.request.orig_uri}}.contains("/./")`
    route {{
    handle @unsafe {{
        respond "Not found" 404
    }}
    @control {{
        method POST
        path /control/v1/enroll /control/v1/poll /control/v1/ack /control/v1/detach
    }}
    handle @control {{
        request_body {{
            max_size 64KB
        }}
        reverse_proxy hub:8090 {{
            transport http {{
                dial_timeout 3s
                response_header_timeout 10s
            }}
        }}
    }}
    @tunnel path {state['ws_path']}
    handle @tunnel {{
        reverse_proxy xray:10000
    }}
    @asset {{
        method GET HEAD
        path_regexp asset {PUBLIC_PATTERN}
        expression `!{{http.request.orig_uri}}.contains("?")`
    }}
    handle @asset {{
{_caddy_asset_handler(settings)}    }}
{_caddy_universal_matcher()}
    handle @universal {{
{_caddy_universal_handler(settings)}    }}
    handle {{
        respond "Not found" 404
    }}
    }}
}}
"""

    if settings.role == "node":
        start = result.index("    @control {")
        end = result.index("    @tunnel path", start)
        result = result[:start] + result[end:]
    if settings.role == "hub" and (not settings.local_node or not state.get("nodes", {}).get("local", {}).get("enabled", True)):
        start = result.index("    @tunnel path")
        end = result.index("    @asset {", start)
        result = result[:start] + result[end:]
    return result + "\nimport /etc/caddy/subscription/*.Caddyfile\n"


def ip_tls(settings):
    if not settings.ip and not settings.http01_only:
        return ""
    profile = "            profile shortlived\n" if settings.ip else ""
    challenge = "            disable_tlsalpn_challenge\n" if settings.http01_only else ""
    return """    tls {
        issuer acme {
            dir https://acme-v02.api.letsencrypt.org/directory
""" + profile + challenge + """        }
    }
"""


def snippet(settings):
    options = ("# Merge default_sni into the ONE existing global options block (Caddy >= 2.11).\n"
               "{\n    default_sni " + settings.domain + "\n}\n" if settings.ip else "")
    return f"""# Review and merge into your host Caddy configuration; do not duplicate an existing site.
{options}{settings.host}:{settings.port} {{
{ip_tls(settings)}    reverse_proxy 127.0.0.1:18090
}}
"""


def ready_nodes(settings, state):
    return [(Settings(**node["settings"]), node["ws_path"]) for node in state["nodes"].values()
            if chains.ready(node) and node.get("publish", True)]


def client_lines(settings, state, user, name=None):
    """Authorized, ready physical and two-hop lines shared across all client formats."""
    if name is None:
        name = next((k for k, v in state.get("users", {}).items() if v is user or v.get("uuid") == user.get("uuid")), None)
    allowed_nodes = access.user_direct_nodes(state, name, user)
    allowed_chains = access.user_chains(state, name, user)
    lines = []
    for node_id, node in state["nodes"].items():
        if node_id in allowed_nodes and chains.ready(node) and node.get("publish", True):
            lines.append((Settings(**node["settings"]), node["ws_path"], user["uuid"]))
    for ident, chain in state.get('chains', {}).items():
        if ident not in allowed_chains:
            continue
        entry, exit_node = (state['nodes'][chain[k]] for k in ('entry', 'exit'))
        if chains.ready(entry) and chains.ready(exit_node):
            endpoint = Settings(**dict(entry['settings'], node_name=chain['name']))
            lines.append((endpoint, entry['ws_path'], chains.credential(user['uuid'], chain['id'])))
    return lines


def vless_uri(endpoint, path, identity):
    """Standard VLESS/WSS/TLS share URI compatible with Shadowrocket, v2rayN, v2rayNG and Karing."""
    params = [
        ("encryption", "none"),
        ("security", "tls"),
        ("type", "ws"),
        ("host", endpoint.host),
        ("path", path),
    ]
    if not endpoint.ip:
        params.append(("sni", endpoint.domain))
    query = urlencode(params, quote_via=quote)
    remark = quote(endpoint.node_name, safe="")
    return f"vless://{identity}@{endpoint.host}:{endpoint.port}?{query}#{remark}"


def base64_subscription(lines):
    uris = [vless_uri(endpoint, path, identity) for endpoint, path, identity in lines]
    if not uris:
        return ""
    return base64.b64encode("\n".join(uris).encode("utf-8")).decode("ascii")


def _render_client_nodes(lines):
    nodes, qx_nodes = [], []
    for endpoint, path, identity in lines:
        node = {"name": endpoint.node_name, "type": "vless", "server": endpoint.domain,
                "port": endpoint.port, "uuid": identity, "network": "ws", "tls": True,
                "servername": endpoint.domain, "skip-cert-verify": False, "udp": False,
                "ws-opts": {"path": path, "headers": {"Host": endpoint.host}}}
        if endpoint.ip:
            del node["servername"]
        nodes.append(node)
        qx_nodes.append(f"vless={endpoint.host}:{endpoint.port}, method=none, password={identity}, "
                        "obfs=wss, " + (f"obfs-host={endpoint.domain}, " if not endpoint.ip else "") +
                        f"obfs-uri={path}, tls-verification=true, fast-open=false, udp-relay=false, tag={endpoint.node_name}\n")
    return nodes, qx_nodes


def client_nodes(settings, state, user, name=None):
    """Selectable physical and two-hop lines shared with the completion probe."""
    return _render_client_nodes(client_lines(settings, state, user, name))


def user_endpoints(settings, state, user, name):
    """Subscription origin plus endpoints reachable by this user's authorized enabled lines."""
    subscription = subscription_endpoint(state) if state.get("subscription") else settings
    allowed_nodes = access.user_direct_nodes(state, name, user)
    allowed_chains = access.user_chains(state, name, user)
    endpoints = []
    seen = set()

    def add(endpoint):
        key = (endpoint.domain, endpoint.port)
        if key not in seen:
            seen.add(key)
            endpoints.append(endpoint)

    for node_id, node in state.get("nodes", {}).items():
        if node_id in allowed_nodes and node.get("enabled") and node.get("publish", True):
            add(Settings(**node["settings"]))
    for ident, chain in state.get("chains", {}).items():
        if ident not in allowed_chains:
            continue
        entry, exit_node = state["nodes"][chain["entry"]], state["nodes"][chain["exit"]]
        if entry.get("enabled") and exit_node.get("enabled"):
            add(Settings(**entry["settings"]))
    return subscription, endpoints


def _bootstrap_rules(subscription, endpoints):
    from .model import Rule
    rules_list = []
    for endpoint in [subscription, *endpoints]:
        address = endpoint.ip
        rule = (Rule("ip4" if address.version == 4 else "ip6", str(address) + ("/32" if address.version == 4 else "/128"), "DIRECT", True)
                if address else Rule("exact", endpoint.domain, "DIRECT"))
        if rule not in rules_list:
            rules_list.append(rule)
    return rules_list + [Rule("exact", "localhost", "DIRECT"), Rule("suffix", "local", "DIRECT"), Rule("suffix", "lan", "DIRECT")]


def _mihomo_inline(entries):
    result = []
    for rule in entries:
        kind, value, *options = rule.clash().split(",")
        result.append(",".join([kind, value, rule.policy, *options]))
    return result


def public_files(settings, state, cache):
    subscription = subscription_endpoint(state) if state.get("subscription") else settings
    shared_routing = groups(subscription, cache["lists"], ())
    shared_map = dict(shared_routing)
    # Precompute all user-independent providers and QX rule slices once so large
    # upstream lists are never re-processed per user.
    legacy_shared = dict(shared_map)
    legacy_shared["direct"] = legacy_shared["cn"] + legacy_shared["direct"]
    shared_providers = {name: yaml_payload(r.clash() for r in legacy_shared[name])
                        for name in RULE_NAMES if name != "bootstrap"}
    force_proxy_rules = shared_map["force-proxy"]
    inline_private_rules = shared_map["inline-private"]
    mihomo_head = _mihomo_inline(force_proxy_rules)
    mihomo_tail = []
    for name, entries in shared_routing:
        if name in ("force-proxy", "bootstrap"):
            continue
        if name in SOURCES:
            mihomo_tail.append("RULE-SET," + name + "," + (POLICY if name == "proxy" else "DIRECT")
                               + (",no-resolve" if name == "lancidr" else ""))
        else:
            mihomo_tail.extend(_mihomo_inline(entries))
    qx_head = "\n".join(r.qx().replace(", DIRECT", ", direct") for r in force_proxy_rules)
    qx_portable_head = "\n".join(r.qx().rsplit(", ", 1)[0] + (", proxy" if r.policy == POLICY else ", direct")
                                 for r in force_proxy_rules)
    tail_rules = [r for name, entries in shared_routing if name not in ("force-proxy", "bootstrap") for r in entries]
    qx_tail = "\n".join(r.qx().replace(", DIRECT", ", direct") for r in tail_rules)
    qx_portable_tail = "\n".join(r.qx().rsplit(", ", 1)[0] + (", proxy" if r.policy == POLICY else ", direct")
                                 for r in tail_rules)
    files = {}
    for user_name, user in state["users"].items():
        base = "sub/" + user["token"] + "/"
        def url(suffix):
            return subscription.origin + canonical_path(user["token"], suffix)
        sub_origin, reachable = user_endpoints(settings, state, user, user_name)
        user_bootstrap = _bootstrap_rules(sub_origin, reachable)
        lines = client_lines(settings, state, user, user_name)
        nodes, qx_nodes = _render_client_nodes(lines)
        names = [node["name"] for node in nodes]
        mihomo_rules = mihomo_head + _mihomo_inline(user_bootstrap) + mihomo_tail
        clash = {"mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "warning", "ipv6": False,
                 "dns": mihomo_dns(sub_origin, reachable),
                 "proxies": nodes, "proxy-groups": [{"name": POLICY, "type": "select", "proxies": names or ["REJECT"]}],
                 "rule-providers": {name: {"type": "http", "behavior": "classical", "format": "yaml", "interval": 86400,
                                             "url": url("rules/" + name + ".yaml"), "path": "./rules/" + name + ".yaml"} for name, _ in shared_routing if name in SOURCES},
                 "rules": mihomo_rules + ["MATCH," + POLICY]}
        files[base + "clash.yaml"] = encoded(clash)
        files[base + "base64.txt"] = base64_subscription(lines)
        for name, content in shared_providers.items():
            files[base + "rules/" + name + ".yaml"] = content
        files[base + "rules/bootstrap.yaml"] = yaml_payload(r.clash() for r in user_bootstrap + inline_private_rules)
        qx_bootstrap = "\n".join(r.qx().replace(", DIRECT", ", direct") for r in user_bootstrap)
        qx_portable_bootstrap = "\n".join(r.qx().rsplit(", ", 1)[0] + (", proxy" if r.policy == POLICY else ", direct")
                                          for r in user_bootstrap)
        inline_prefix = force_proxy_rules + user_bootstrap + inline_private_rules
        files[base + "qx/nodes.txt"] = "".join(qx_nodes)
        files[base + "qx/rules.list"] = qx_head + "\n" + qx_bootstrap + "\n" + qx_tail + "\n"
        files[base + "qx/rules-portable.list"] = qx_portable_head + "\n" + qx_portable_bootstrap + "\n" + qx_portable_tail + "\n"
        files[base + "qx/full.conf"] = f"""# proxy-stack v1.0.0; Quantumult X native iOS import remains UNVERIFIED.
# Rules: {cache['quality']}; URLs below are private credentials.
# No ready nodes means normally proxied traffic is REJECTED.
# Ready nodes: {len(nodes)}. If zero, wait for node startup/ack and check proxyctl node list.
[general]
server_check_url = http://www.apple.com/generate_204

[dns]
no-ipv6
server = 223.5.5.5
server = 119.29.29.29

[policy]
static = {POLICY}, {", ".join(names) if names else "reject"}

[server_remote]
{url("qx/nodes.txt")}, tag=proxy-stack-node, update-interval=86400, enabled=true

[filter_remote]
{url("qx/rules.list")}, tag=proxy-stack-rules, update-interval=86400, enabled=true

[server_local]

[filter_local]
{chr(10).join(r.qx().replace(", DIRECT", ", direct") for r in inline_prefix)}
final, {POLICY}

[rewrite_remote]

[rewrite_local]

[task_local]

[http_backend]

[mitm]
"""
    return files


def subscription_site(endpoint, upstream=None, identity=None):
    """Exact assets only; never expose WebSocket/control paths on an alias.

    A host alias uses verified HTTPS to the original public entry. A container
    alias serves the same immutable public revision directly.
    """
    if upstream:
        handler = f"""        reverse_proxy {upstream.origin} {{
            header_up Host {upstream.host}
            transport http {{
                tls_server_name {upstream.domain}
                dial_timeout 3s
                response_header_timeout 10s
            }}
        }}
"""
        universal_handler = handler
    else:
        handler = _caddy_asset_handler(endpoint)
        universal_handler = _caddy_universal_handler(endpoint)
    text = f"""{endpoint.host}:{endpoint.port} {{
    @unsafe expression `{{http.request.orig_uri}}.contains("%") || {{http.request.orig_uri}}.contains("..") || {{http.request.orig_uri}}.contains("//") || {{http.request.orig_uri}}.contains("/./")`
    route {{
    handle @unsafe {{
        respond "Not found" 404
    }}
    @subscription {{
        method GET HEAD
        path_regexp subscription {PUBLIC_PATTERN}
        expression `!{{http.request.orig_uri}}.contains("?")`
    }}
    handle @subscription {{
{handler}    }}
{_caddy_universal_matcher()}
    handle @universal {{
{universal_handler}    }}
    handle {{
        respond "Not found" 404
    }}
    }}
}}
"""
    if upstream:
        text = text.removesuffix("}\n") + '    handle_errors {\n        respond "Not found" 404\n    }\n}\n'
    if identity:
        text = '# BEGIN ' + identity + '\n' + text + '# END ' + identity + '\n'
    return text
