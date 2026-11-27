"""Comprehensive unit tests for universal multi-client & Shadowrocket Base64 subscriptions."""
import base64
import contextlib
import io
import json
import os
import re
import tempfile
import unittest
import urllib.error
from dataclasses import asdict
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

from proxy_stack import chains, render, rules
from proxy_stack.cli import main, verify
from proxy_stack.control import Hub, decode_code
from proxy_stack.model import Settings
from proxy_stack.routes import (
    PUBLIC_PATTERN,
    UNIVERSAL_PATTERN,
    UNIVERSAL_QUERY_ALLOWED,
    UNIVERSAL_QUERY_BASE64,
    UNIVERSAL_QUERY_CLASH,
    UNIVERSAL_UA_CLASH,
    asset_paths,
    labelled_paths,
    universal_path,
)
from proxy_stack.storage import Store
from proxy_stack.topology import initialize


def decode_base64_uris(content):
    if not content:
        return []
    raw = base64.b64decode(content.encode("ascii"), validate=True).decode("utf-8")
    return raw.splitlines()


def parse_vless(uri):
    parts = urlsplit(uri)
    params = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
    return {
        "scheme": parts.scheme,
        "uuid": parts.username,
        "hostname": parts.hostname,
        "port": parts.port,
        "netloc": parts.netloc,
        "query_raw": parts.query,
        "params": params,
        "fragment_raw": parts.fragment,
        "remark": unquote(parts.fragment),
    }


class UniversalSubscriptionRenderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name).resolve() / "data")
        self.store.init(Settings("seoul.example.com", "首尔直连", port=52789, lease_seconds=10))
        self.hub = Hub(self.store)
        self.peers = {}

    def _enroll(self, domain, name, port, id_char, tok_char, ws_char):
        code = decode_code(self.hub.code())
        peer = {"id": id_char * 48, "token": tok_char * 48}
        self.hub.enroll({
            "secret": code["secret"],
            "peer": peer,
            "settings": asdict(Settings(domain, name, port=port, role="node")),
            "ws_path": "/ws/" + ws_char * 48,
        })
        self.peers[peer["id"]] = "Bearer " + peer["id"] + ":" + peer["token"]
        return peer["id"]

    def _sync_all(self):
        for nid, node in self.store.state()["nodes"].items():
            if not node["enabled"]:
                continue
            desired = self.hub.exchange("poll", {"generation": node["acked"]}, self.peers.get(nid), local=nid == "local")
            self.hub.exchange("ack", {"generation": desired["generation"]}, self.peers.get(nid), local=nid == "local")

    def _read_user(self, name):
        token = self.store.state()["users"][name]["token"]
        root = self.store.current() / "sub" / token
        return {
            "clash": json.loads((root / "clash.yaml").read_text()),
            "base64_raw": (root / "base64.txt").read_text(),
            "uris": decode_base64_uris((root / "base64.txt").read_text()),
        }

    def test_vless_uri_format_domain_ipv4_ipv6_and_utf8_remarks(self):
        uid = "11111111-2222-4333-8444-555555555555"
        ws = "/ws/" + "a" * 48

        dom = Settings("seoul.example.com", "美国68经首尔", port=52789)
        uri_dom = render.vless_uri(dom, ws, uid)
        p_dom = parse_vless(uri_dom)
        self.assertEqual(p_dom["scheme"], "vless")
        self.assertEqual(p_dom["uuid"], uid)
        self.assertEqual(p_dom["hostname"], "seoul.example.com")
        self.assertEqual(p_dom["port"], 52789)
        self.assertEqual(p_dom["params"], {
            "encryption": "none",
            "security": "tls",
            "type": "ws",
            "host": "seoul.example.com",
            "path": ws,
            "sni": "seoul.example.com",
        })
        self.assertIn("path=%2Fws%2F", p_dom["query_raw"])
        self.assertEqual(p_dom["remark"], "美国68经首尔")
        self.assertNotIn("美国", p_dom["fragment_raw"])

        ip4 = Settings("8.8.8.8", "Seoul IPv4 (1)", port=443)
        uri_ip4 = render.vless_uri(ip4, ws, uid)
        p_ip4 = parse_vless(uri_ip4)
        self.assertEqual(p_ip4["hostname"], "8.8.8.8")
        self.assertEqual(p_ip4["port"], 443)
        self.assertNotIn("sni", p_ip4["params"])
        self.assertEqual(p_ip4["params"]["host"], "8.8.8.8")
        self.assertEqual(p_ip4["params"]["path"], ws)
        self.assertEqual(p_ip4["remark"], "Seoul IPv4 (1)")
        self.assertIn("%20", p_ip4["fragment_raw"])
        self.assertNotIn("+", p_ip4["fragment_raw"])

        ip6 = Settings("2606:4700:4700::1111", "IPv6 节点", port=8443)
        uri_ip6 = render.vless_uri(ip6, ws, uid)
        p_ip6 = parse_vless(uri_ip6)
        self.assertIn("[2606:4700:4700::1111]:8443", p_ip6["netloc"])
        self.assertEqual(p_ip6["hostname"], "2606:4700:4700::1111")
        self.assertEqual(p_ip6["port"], 8443)
        self.assertNotIn("sni", p_ip6["params"])
        self.assertEqual(p_ip6["params"]["host"], "[2606:4700:4700::1111]")
        self.assertEqual(p_ip6["remark"], "IPv6 节点")

    def test_base64_matches_clash_for_direct_chains_hidden_direct_and_acl_isolation(self):
        usa1 = self._enroll("usa1.example.com", "美国直连1", 443, "a", "b", "c")
        usa2 = self._enroll("usa2.example.com", "美国直连2", 8443, "d", "e", "f")
        self._sync_all()
        self.hub.chain("add", "usa_line1", "美国经首尔", "local", usa1)
        self.hub.chain("add", "usa_line2", "美国68经首尔", "local", usa2)
        self.hub.publish(usa1, False)  # Hidden direct node; chain through usa1 stays visible
        self._sync_all()

        self.store.mutate_user("add", "empty_user")
        self.store.mutate_user("add", "chain_only", chains=["usa_line2"])
        self.store.mutate_user("add", "direct_only", nodes=["local"])
        # Inject legacy user without access field
        state = self.store.state()
        legacy = Store.credentials()
        state["users"]["legacy"] = legacy
        self.store.commit(state, rules.bootstrap(), private=True)
        self._sync_all()

        state = self.store.state()
        local_ws = state["ws_path"]
        line1_id = state["chains"]["usa_line1"]["id"]
        line2_id = state["chains"]["usa_line2"]["id"]

        # Owner & legacy: local direct + usa2 direct (usa1 hidden) + both chains
        for uname in ("owner", "legacy"):
            data = self._read_user(uname)
            user = state["users"][uname]
            parsed = [parse_vless(u) for u in data["uris"]]
            self.assertEqual([p["remark"] for p in parsed], ["首尔直连", "美国直连2", "美国经首尔", "美国68经首尔"])
            self.assertEqual([p["remark"] for p in parsed], [p["name"] for p in data["clash"]["proxies"]])
            # Hidden direct usa1 must not appear as direct node
            self.assertNotIn("usa1.example.com", "\n".join(data["uris"]))
            # Two-hop chains use entry (seoul) endpoint, port, ws_path, SNI, Host, and derived UUID
            c1, c2 = parsed[2], parsed[3]
            self.assertEqual(c1["hostname"], "seoul.example.com")
            self.assertEqual(c1["port"], 52789)
            self.assertEqual(c1["params"]["path"], local_ws)
            self.assertEqual(c1["params"]["sni"], "seoul.example.com")
            self.assertEqual(c1["params"]["host"], "seoul.example.com")
            self.assertEqual(c1["uuid"], chains.credential(user["uuid"], line1_id))
            self.assertEqual(c2["uuid"], chains.credential(user["uuid"], line2_id))

        # Chain-only restricted friend: ONLY usa_line2, zero leakage of exit domains or raw UUID
        co = self._read_user("chain_only")
        co_user = state["users"]["chain_only"]
        self.assertEqual(len(co["uris"]), 1)
        p = parse_vless(co["uris"][0])
        self.assertEqual(p["remark"], "美国68经首尔")
        self.assertEqual(p["hostname"], "seoul.example.com")
        self.assertEqual(p["port"], 52789)
        self.assertEqual(p["params"]["path"], local_ws)
        self.assertEqual(p["uuid"], chains.credential(co_user["uuid"], line2_id))
        decoded_text = "\n".join(co["uris"])
        self.assertNotIn("usa1.example.com", decoded_text)
        self.assertNotIn("usa2.example.com", decoded_text)
        self.assertNotIn(co_user["uuid"], decoded_text)
        self.assertNotIn(chains.credential(co_user["uuid"], line1_id), decoded_text)

        # Direct-only restricted friend: ONLY local
        do = self._read_user("direct_only")
        self.assertEqual([parse_vless(u)["remark"] for u in do["uris"]], ["首尔直连"])
        self.assertEqual(parse_vless(do["uris"][0])["uuid"], state["users"]["direct_only"]["uuid"])

        # Empty-ACL user: empty valid Base64, zero nodes, zero leakage
        empty = self._read_user("empty_user")
        self.assertEqual(empty["base64_raw"], "")
        self.assertEqual(empty["uris"], [])
        self.assertEqual(base64.b64decode(empty["base64_raw"]), b"")


class CaddyRoutingAndCLITests(unittest.TestCase):
    def test_universal_regex_patterns_and_precedence_rules(self):
        token = "a" * 48
        uni_re = re.compile(UNIVERSAL_PATTERN)
        pub_re = re.compile(PUBLIC_PATTERN)
        self.assertIsNotNone(uni_re.fullmatch("/" + token + "/sub"))
        self.assertIsNone(pub_re.fullmatch("/" + token + "/sub"))
        self.assertIsNotNone(pub_re.fullmatch("/" + token + "/base64"))
        self.assertIsNotNone(pub_re.fullmatch("/sub/" + token + "/base64.txt"))
        for bad in ("/" + token + "/sub/", "/sub/" + token + "/sub", "/" + "g" * 48 + "/sub", "/" + token):
            self.assertIsNone(uni_re.fullmatch(bad), bad)

        for q in ("target=clash", "target=CLASH", "target=mihomo", "target=Mihomo"):
            self.assertIsNotNone(re.fullmatch(UNIVERSAL_QUERY_ALLOWED, q), q)
            self.assertIsNotNone(re.fullmatch(UNIVERSAL_QUERY_CLASH, q), q)
            self.assertIsNone(re.fullmatch(UNIVERSAL_QUERY_BASE64, q), q)
        for q in ("target=base64", "target=BASE64", "target=shadowrocket", "target=Shadowrocket",
                  "target=v2ray", "target=v2rayn", "target=v2rayN", "target=uri", "target=URI"):
            self.assertIsNotNone(re.fullmatch(UNIVERSAL_QUERY_ALLOWED, q), q)
            self.assertIsNotNone(re.fullmatch(UNIVERSAL_QUERY_BASE64, q), q)
            self.assertIsNone(re.fullmatch(UNIVERSAL_QUERY_CLASH, q), q)
        for bad_q in ("", "extra=1", "target=unknown", "target=clash&extra=1", "foo=bar&target=clash"):
            self.assertIsNone(re.fullmatch(UNIVERSAL_QUERY_ALLOWED, bad_q), bad_q)

        for clash_ua in ("clash-verge/v2.0.1", "mihomo/1.19.15", "ClashMetaForAndroid/2.10",
                         "FlClash/v0.8.7", "Stash/2.6.0", "ClashX/1.118.0", "MihomoParty/1.5"):
            self.assertIsNotNone(re.search(UNIVERSAL_UA_CLASH, clash_ua), clash_ua)
        for non_clash_ua in ("Shadowrocket/2300 CFNetwork/1498", "v2rayN/7.0", "v2rayNG/1.8.29",
                             "Karing/1.0.32", "curl/8.7.1", "Mozilla/5.0", ""):
            self.assertIsNone(re.search(UNIVERSAL_UA_CLASH, non_clash_ua), non_clash_ua)

    def test_caddyfile_generation_contains_universal_and_preserves_backward_compat(self):
        for role, local in (("hub", True), ("hub", False)):
            settings = Settings("proxy.example.com", "Seoul", port=52789, role=role, local_node=local)
            state = {"ws_path": "/ws/" + "b" * 48, "settings": asdict(settings),
                     "users": {"owner": {"token": "a" * 48, "uuid": "00000000-0000-4000-8000-000000000001"}}}
            initialize(state)
            for external in (False, True):
                cfg = render.caddy(settings, state, external=external)
                self.assertIn("path_regexp universal " + UNIVERSAL_PATTERN, cfg)
                self.assertIn("handle @universal {", cfg)
                self.assertIn("@u_target_clash", cfg)
                self.assertIn("@u_ua_clash", cfg)
                self.assertIn("rewrite * /sub/{re.universal.1}/clash.yaml", cfg)
                self.assertIn("rewrite * /sub/{re.universal.1}/base64.txt", cfg)
                self.assertIn('header Vary "User-Agent"', cfg)
                self.assertIn('header profile-update-interval "24"', cfg)
                self.assertIn('Content-Disposition `attachment; filename="proxy-stack.yaml"`', cfg)
                self.assertIn('Content-Disposition `attachment; filename="proxy-stack"`', cfg)
                # Non-universal assets still reject query strings
                self.assertIn('!{http.request.orig_uri}.contains("?")', cfg)
                # Legacy /clash and /base64 rewrites exist
                self.assertIn("/clash$", cfg)
                self.assertIn("/base64$", cfg)

        # Both container and host-upstream subscription alias sites support universal endpoint
        alias_ep = Settings("sub.example.com", "Subscription", port=443)
        upstream_ep = Settings("8.8.8.8", "Hub", port=52789)
        container_site = render.subscription_site(alias_ep)
        self.assertIn("handle @universal {", container_site)
        self.assertIn("rewrite * /sub/{re.universal.1}/base64.txt", container_site)
        self.assertNotIn("/control/", container_site)
        self.assertNotIn("/ws/", container_site)

        host_site = render.subscription_site(alias_ep, upstream=upstream_ep, identity="proxy-stack-sub-0123456789abcdef")
        self.assertIn("handle @universal {", host_site)
        self.assertIn("reverse_proxy https://8.8.8.8:52789", host_site)
        self.assertNotIn("/control/", host_site)
        self.assertNotIn("/ws/", host_site)

    def test_cli_links_user_add_and_verify_universal_failure_detection(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        store = Store(Path(temp.name).resolve() / "data")
        store.init(Settings("proxy.example.com", "Seoul", port=52789))

        def run_cli(*argv):
            out = io.StringIO()
            with patch.dict(os.environ, {"PROXY_STACK_DATA": str(store.root)}), contextlib.redirect_stdout(out):
                code = main(list(argv))
            return code, out.getvalue()

        code, out = run_cli("user", "add", "alice")
        self.assertEqual(code, 0)
        self.assertIn("links --user alice --labelled", out)
        # Never leak token or UUID in user add output
        alice = store.state()["users"]["alice"]
        self.assertNotIn(alice["token"], out)
        self.assertNotIn(alice["uuid"], out)

        code, out = run_cli("links", "--user", "alice", "--labelled")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertTrue(lines[0].endswith("/" + alice["token"] + "/sub"))
        self.assertIn("通用订阅", lines[0])
        self.assertIn("Shadowrocket", lines[0])
        self.assertIn("?target=clash|base64", lines[0])
        self.assertTrue(any(line.endswith("/" + alice["token"] + "/clash") for line in lines))
        self.assertTrue(any(line.endswith("/" + alice["token"] + "/base64") for line in lines))

        # Verify catches missing universal headers or wrong target routing
        owner_token = store.state()["users"]["owner"]["token"]
        paths = asset_paths(owner_token)
        uni = universal_path(owner_token)

        def make_opener(break_universal=None):
            def fake_open(req, timeout=20):
                url = req if isinstance(req, str) else req.full_url
                raw = url.removeprefix("https://proxy.example.com:52789")
                method = "GET" if isinstance(req, str) else req.get_method()
                if raw == uni or raw.startswith(uni + "?"):
                    query = raw.split("?", 1)[1] if "?" in raw else ""
                    if "?" in raw and not re.fullmatch(UNIVERSAL_QUERY_ALLOWED, query):
                        if break_universal == "expose_invalid_query":
                            r = io.BytesIO(b"leaked")
                            r.status = 200
                            r.headers = Message()
                            return r
                        raise urllib.error.HTTPError(url, 404, "not found", None, None)
                    ua = "" if isinstance(req, str) else (req.get_header("User-agent") or "")
                    is_clash = bool(re.fullmatch(UNIVERSAL_QUERY_CLASH, query)) or (
                        "?" not in raw and bool(re.search(UNIVERSAL_UA_CLASH, ua))
                    )
                    if break_universal == "wrong_routing":
                        is_clash = not is_clash
                    rel = "sub/" + owner_token + ("/clash.yaml" if is_clash else "/base64.txt")
                    mime = "application/yaml" if is_clash else "text/plain"
                    r = io.BytesIO(b"" if method == "HEAD" else (store.current() / rel).read_bytes())
                    r.status = 200
                    r.headers = Message()
                    for k, v in (("Content-Type", mime + "; charset=utf-8"), ("Cache-Control", "no-store"),
                                 ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
                                 ("Vary", "User-Agent"), ("profile-update-interval", "24"),
                                 ("Content-Disposition", 'attachment; filename="proxy-stack"')):
                        if break_universal == "missing_interval" and k == "profile-update-interval":
                            continue
                        r.headers[k] = v
                    return r
                for clean, name, mime in paths:
                    if raw in (clean, "/" + name):
                        r = io.BytesIO(b"" if method == "HEAD" else (store.current() / name).read_bytes())
                        r.status = 200
                        r.headers = Message()
                        for k, v in (("Content-Type", mime), ("Cache-Control", "no-store"),
                                     ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff")):
                            r.headers[k] = v
                        return r
                raise urllib.error.HTTPError(url, 404, "not found", None, None)
            return fake_open

        for mode in ("wrong_routing", "missing_interval", "expose_invalid_query"):
            with self.subTest(mode=mode), patch("proxy_stack.cli.urllib.request.build_opener") as build:
                build.return_value.open.side_effect = make_opener(mode)
                with self.assertRaises(ValueError):
                    verify(store)


if __name__ == "__main__":
    unittest.main()
