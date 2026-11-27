"""Unit and regression tests for per-user node/chain ACL and customized subscriptions."""
import contextlib
import copy
import hashlib
import io
import json
import os
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from proxy_stack import access, chains, finish, render, rules
from proxy_stack.cli import main, verify
from proxy_stack.control import Hub, decode_code
from proxy_stack.model import Settings
from proxy_stack.routes import asset_paths
from proxy_stack.runtime import validate_desired
from proxy_stack.storage import Store, atomic_file


class AccessControlTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name) / "data")
        self.store.init(Settings("hub.example.com", "Seoul", lease_seconds=10))
        self.hub = Hub(self.store)
        self.peers = {}
        self.exit1 = self._enroll("usa1.example.com", "USA1", "a", "b", "c")
        self.exit2 = self._enroll("usa2.example.com", "USA2", "d", "e", "f")
        self.sync_all()

    def _enroll(self, domain, name, id_char, tok_char, ws_char):
        code = decode_code(self.hub.code())
        peer = {"id": id_char * 48, "token": tok_char * 48}
        self.hub.enroll({
            "secret": code["secret"],
            "peer": peer,
            "settings": dict(self.store.state()["settings"], domain=domain, node_name=name, role="node"),
            "ws_path": "/ws/" + ws_char * 48,
        })
        self.peers[peer["id"]] = "Bearer " + peer["id"] + ":" + peer["token"]
        return peer["id"]

    def poll(self, ident):
        return self.hub.exchange(
            "poll",
            {"generation": self.store.state()["nodes"][ident]["acked"]},
            self.peers.get(ident),
            local=ident == "local",
        )

    def sync(self, *idents):
        for ident in idents:
            desired = self.poll(ident)
            self.hub.exchange(
                "ack",
                {"generation": desired["generation"]},
                self.peers.get(ident),
                local=ident == "local",
            )

    def sync_all(self):
        active = [nid for nid, node in self.store.state()["nodes"].items() if node["enabled"]]
        self.sync(*active)

    def user_files(self, name):
        token = self.store.state()["users"][name]["token"]
        root = self.store.current() / "sub" / token
        return {str(p.relative_to(root)): p.read_text() for p in root.rglob("*") if p.is_file()}

    def test_least_privilege_default_and_no_unnecessary_generation_bump(self):
        before_gen = {k: v["desired"] for k, v in self.store.state()["nodes"].items()}
        self.store.mutate_user("add", "bob")
        state = self.store.state()
        self.assertEqual(state["users"]["bob"]["access"], {"mode": "restricted", "nodes": [], "chains": []})
        # Adding a user with empty scope must not bump generations or mark nodes pending.
        for nid, node in state["nodes"].items():
            self.assertEqual(node["desired"], before_gen[nid])
            self.assertTrue(node["ready"])
            desired = self.poll(nid)
            self.assertNotIn(state["users"]["bob"]["uuid"], desired["users"])
        files = self.user_files("bob")
        clash = json.loads(files["clash.yaml"])
        self.assertEqual(clash["proxies"], [])
        self.assertEqual(clash["proxy-groups"][0]["proxies"], ["REJECT"])
        self.assertEqual(files["qx/nodes.txt"], "")
        self.assertIn("static = VPS, reject", files["qx/full.conf"])
        # No unauthorized private node domains leak to bob.
        for filename, content in files.items():
            self.assertNotIn("usa1.example.com", content, filename)
            self.assertNotIn("usa2.example.com", content, filename)
        # Local hub Xray config also excludes bob.
        local_xray = json.loads((self.store.runtime / "xray/config.json").read_text())
        self.assertNotIn(state["users"]["bob"]["uuid"], [c["id"] for c in local_xray["inbounds"][0]["settings"]["clients"]])

    def test_legacy_user_without_access_field_keeps_full_access(self):
        self.hub.chain("add", "c1", "USA1 via Seoul", "local", self.exit1)
        self.hub.chain("add", "c2", "USA2 via Seoul", "local", self.exit2)
        self.sync_all()
        # Inject a legacy user directly into state.json without an "access" field.
        state = self.store.state()
        legacy = Store.credentials()
        state["users"]["legacy"] = legacy
        self.store.commit(state, rules.bootstrap(), private=True)
        loaded = self.store.state()
        self.assertNotIn("access", loaded["users"]["legacy"])
        self.assertTrue(access.is_unrestricted("legacy", loaded["users"]["legacy"]))
        for nid in ("local", self.exit1, self.exit2):
            self.assertIn(legacy["uuid"], self.poll(nid)["users"])
        local_desired = self.poll("local")
        for route in local_desired["chains"]:
            self.assertIn(legacy["uuid"], route["users"])
        clash = json.loads(self.user_files("legacy")["clash.yaml"])
        self.assertEqual([p["name"] for p in clash["proxies"]], ["Seoul", "USA1", "USA2", "USA1 via Seoul", "USA2 via Seoul"])
        # Legacy user appears as "all" in user_list and user_access, and can be restricted via deny --all or set.
        listed = {u["name"]: u for u in self.store.user_list()}
        self.assertEqual(listed["legacy"]["access"], "all")
        with self.assertRaises(ValueError):
            self.store.mutate_user("grant", "legacy", nodes=["local"])
        with self.assertRaises(ValueError):
            self.store.mutate_user("deny", "legacy", nodes=["local"])
        self.store.mutate_user("set", "legacy", chains=["c2"])
        self.assertEqual(self.store.user_access("legacy")["access"], "restricted")
        self.assertEqual([c["ident"] for c in self.store.user_access("legacy")["chains"]], ["c2"])

    def test_chain_only_user_hard_enforcement_and_no_bootstrap_leak(self):
        self.hub.chain("add", "c1", "USA1 via Seoul", "local", self.exit1)
        self.hub.chain("add", "c2", "USA2 via Seoul", "local", self.exit2)
        self.sync_all()
        before = {k: v["desired"] for k, v in self.store.state()["nodes"].items()}
        self.store.mutate_user("add", "bob", chains=["c2"])
        state = self.store.state()
        bob_uuid = state["users"]["bob"]["uuid"]
        # Generation bumps ONLY on entry (local) and exit2, NOT exit1.
        self.assertGreater(state["nodes"]["local"]["desired"], before["local"])
        self.assertGreater(state["nodes"][self.exit2]["desired"], before[self.exit2])
        self.assertEqual(state["nodes"][self.exit1]["desired"], before[self.exit1])
        self.assertTrue(state["nodes"][self.exit1]["ready"])
        self.sync("local", self.exit2)
        # Entry (local): bob NOT in direct users, bob ONLY in c2 route users.
        local_desired = self.poll("local")
        self.assertNotIn(bob_uuid, local_desired["users"])
        routes_by_id = {r["id"]: r for r in local_desired["chains"]}
        c1_id = state["chains"]["c1"]["id"]
        c2_id = state["chains"]["c2"]["id"]
        self.assertNotIn(bob_uuid, routes_by_id[c1_id]["users"])
        self.assertIn(bob_uuid, routes_by_id[c2_id]["users"])
        # Exit1: bob NOT in users; Exit2: bob IN users with exact 4-field schema.
        exit1_desired = self.poll(self.exit1)
        exit2_desired = self.poll(self.exit2)
        self.assertEqual(set(exit1_desired), {"generation", "lease_seconds", "ws_path", "users"})
        self.assertEqual(set(exit2_desired), {"generation", "lease_seconds", "ws_path", "users"})
        self.assertNotIn(bob_uuid, exit1_desired["users"])
        self.assertIn(bob_uuid, exit2_desired["users"])
        # Check entry Xray config directly.
        xray = json.loads((self.store.runtime / "xray/config.json").read_text())
        client_ids = {c["id"] for c in xray["inbounds"][0]["settings"]["clients"]}
        self.assertNotIn(bob_uuid, client_ids)
        self.assertNotIn(chains.credential(bob_uuid, c1_id), client_ids)
        self.assertIn(chains.credential(bob_uuid, c2_id), client_ids)
        self.assertEqual(xray["routing"]["rules"][-1], {"type": "field", "inboundTag": ["managed"], "outboundTag": "reject"})
        # Check customized subscription & bootstrap leak prevention.
        files = self.user_files("bob")
        clash = json.loads(files["clash.yaml"])
        self.assertEqual([p["name"] for p in clash["proxies"]], ["USA2 via Seoul"])
        self.assertEqual(clash["proxies"][0]["server"], "hub.example.com")
        self.assertEqual(clash["proxies"][0]["uuid"], chains.credential(bob_uuid, c2_id))
        self.assertEqual(clash["proxy-groups"][0]["proxies"], ["USA2 via Seoul"])
        self.assertEqual(len(files["qx/nodes.txt"].splitlines()), 1)
        self.assertIn("tag=USA2 via Seoul", files["qx/nodes.txt"])
        self.assertIn("static = VPS, USA2 via Seoul", files["qx/full.conf"])
        for filename, content in files.items():
            self.assertNotIn("usa1.example.com", content, filename)
            self.assertNotIn("usa2.example.com", content, filename)
            self.assertNotIn(bob_uuid, content, filename)

    def test_dual_role_node_entry_for_a_and_exit_for_b(self):
        # exit1 is entry for chain A (exit1 -> exit2) and exit for chain B (local -> exit1).
        self.hub.chain("add", "chain_a", "USA2 via USA1", self.exit1, self.exit2)
        self.hub.chain("add", "chain_b", "USA1 via Seoul", "local", self.exit1)
        self.sync_all()
        self.store.mutate_user("add", "only_a", chains=["chain_a"])
        self.store.mutate_user("add", "only_b", chains=["chain_b"])
        self.store.mutate_user("add", "direct_m", nodes=[self.exit1])
        self.sync_all()
        state = self.store.state()
        ua, ub, ud = (state["users"][k]["uuid"] for k in ("only_a", "only_b", "direct_m"))
        mid = self.poll(self.exit1)
        # On exit1: direct inbound allows owner, only_b (via chain_b exit), direct_m; NOT only_a.
        self.assertNotIn(ua, mid["users"])
        self.assertIn(ub, mid["users"])
        self.assertIn(ud, mid["users"])
        # On exit1: chain_a entry route allows owner and only_a; NOT only_b or direct_m.
        route_a = mid["chains"][0]
        self.assertIn(ua, route_a["users"])
        self.assertNotIn(ub, route_a["users"])
        self.assertNotIn(ud, route_a["users"])
        # On exit2: allows owner and only_a; NOT only_b or direct_m.
        end = self.poll(self.exit2)
        self.assertIn(ua, end["users"])
        self.assertNotIn(ub, end["users"])
        self.assertNotIn(ud, end["users"])
        # only_a's subscription only connects to exit1 (entry of chain_a), never leaks exit2.
        for filename, content in self.user_files("only_a").items():
            self.assertIn("usa1.example.com", json.loads(self.user_files("only_a")["clash.yaml"])["dns"]["fake-ip-filter"])
            self.assertNotIn("usa2.example.com", content, filename)

    def test_empty_direct_users_and_empty_chain_users_in_xray_and_validation(self):
        route_id = "1" * 48
        u1 = "00000000-0000-4000-8000-000000000001"
        ws = "/ws/" + "2" * 48
        route = {"id": route_id, "exit": {"domain": "usa1.example.com", "port": 443, "ws_path": "/ws/" + "3" * 48}, "users": [u1]}
        # Entry node with 0 direct users and 1 chain user is valid.
        desired = {"generation": 2, "lease_seconds": 300, "ws_path": ws, "users": [], "chains": [route]}
        validate_desired(desired, ws)
        cfg = json.loads(render.xray({"ws_path": ws, "users": {}, "chains": [route]}))
        # Must NOT emit any rule with empty user list.
        for rule in cfg["routing"]["rules"]:
            if "user" in rule:
                self.assertTrue(len(rule["user"]) > 0)
        self.assertEqual(len(cfg["inbounds"][0]["settings"]["clients"]), 1)
        self.assertEqual(cfg["inbounds"][0]["settings"]["clients"][0]["id"], chains.credential(u1, route_id))
        self.assertEqual(cfg["routing"]["rules"][-1]["outboundTag"], "reject")
        # Entry node with 1 direct user and chain with 0 users renders cleanly.
        empty_route = dict(route, users=[])
        validate_desired({"generation": 2, "lease_seconds": 300, "ws_path": ws, "users": [u1], "chains": [empty_route]}, ws)
        cfg2 = json.loads(render.xray({"ws_path": ws, "users": {"0": {"uuid": u1}}, "chains": [empty_route]}))
        self.assertEqual(len(cfg2["inbounds"][0]["settings"]["clients"]), 1)
        self.assertEqual(cfg2["inbounds"][0]["settings"]["clients"][0]["id"], u1)
        # Zero direct users AND zero chain users is rejected by validate_desired.
        with self.assertRaises(ValueError):
            validate_desired({"generation": 2, "lease_seconds": 300, "ws_path": ws, "users": [], "chains": [empty_route]}, ws)
        # Invalid UUID or duplicate UUID in route['users'] is rejected.
        for bad_users in (["not-a-uuid"], [u1, u1], "bad"):
            with self.assertRaises(ValueError):
                validate_desired(dict(desired, chains=[dict(route, users=bad_users)]), ws)

    def test_grant_deny_set_owner_protection_and_atomic_rollback(self):
        self.hub.chain("add", "c1", "USA1 via Seoul", "local", self.exit1)
        self.sync_all()
        self.store.mutate_user("add", "alice")
        # Owner cannot be restricted or modified.
        for action, kwargs in (
            ("deny", {"all_access": True}),
            ("deny", {"nodes": ["local"]}),
            ("set", {"none_access": True}),
            ("set", {"nodes": ["local"]}),
            ("grant", {"all_access": True}),
            ("add", {"all_access": True}),
            ("revoke", {}),
        ):
            with self.assertRaises(ValueError):
                self.store.mutate_user(action, "owner", **kwargs)
        # Grant nodes & chains incrementally.
        self.store.mutate_user("grant", "alice", nodes=["local"])
        self.assertEqual(self.store.state()["users"]["alice"]["access"], {"mode": "restricted", "nodes": ["local"], "chains": []})
        self.store.mutate_user("grant", "alice", chains=["c1"])
        self.assertEqual(self.store.state()["users"]["alice"]["access"], {"mode": "restricted", "nodes": ["local"], "chains": ["c1"]})
        # Deny specific node.
        self.store.mutate_user("deny", "alice", nodes=["local"])
        self.assertEqual(self.store.state()["users"]["alice"]["access"], {"mode": "restricted", "nodes": [], "chains": ["c1"]})
        # Switch to --all, then deny --all back to restricted empty.
        self.store.mutate_user("grant", "alice", all_access=True)
        self.assertEqual(self.store.state()["users"]["alice"]["access"], {"mode": "all"})
        self.store.mutate_user("deny", "alice", all_access=True)
        self.assertEqual(self.store.state()["users"]["alice"]["access"], {"mode": "restricted", "nodes": [], "chains": []})
        # Atomic set.
        self.store.mutate_user("set", "alice", nodes=[self.exit1], chains=["c1"])
        self.assertEqual(self.store.state()["users"]["alice"]["access"], {"mode": "restricted", "nodes": [self.exit1], "chains": ["c1"]})
        self.store.mutate_user("set", "alice", none_access=True)
        self.assertEqual(self.store.state()["users"]["alice"]["access"], {"mode": "restricted", "nodes": [], "chains": []})
        # Invalid flag combinations rejected cleanly without changing state.
        before = self.store.state()
        for action, kwargs in (
            ("add", {"all_access": True, "nodes": ["local"]}),
            ("grant", {}),
            ("grant", {"all_access": True, "chains": ["c1"]}),
            ("deny", {}),
            ("deny", {"all_access": True, "nodes": ["local"]}),
            ("set", {}),
            ("set", {"all_access": True, "none_access": True}),
            ("set", {"none_access": True, "nodes": ["local"]}),
            ("grant", {"nodes": ["missing"]}),
            ("grant", {"chains": ["missing"]}),
        ):
            with self.assertRaises(ValueError):
                self.store.mutate_user(action, "bob" if action == "add" else "alice", **kwargs)
            self.assertEqual(self.store.state(), before)

    def test_pruning_on_chain_remove_node_remove_and_detach(self):
        self.hub.chain("add", "c1", "USA1 via Seoul", "local", self.exit1)
        self.hub.chain("add", "c2", "USA2 via Seoul", "local", self.exit2)
        self.sync_all()
        self.store.mutate_user("add", "bob", nodes=[self.exit1], chains=["c2"])
        self.sync_all()
        exit2_gen_before = self.store.state()["nodes"][self.exit2]["desired"]
        # Removing c2 prunes c2 from bob AND bumps exit2 because bob lost exit2 access!
        self.hub.chain("remove", "c2")
        state = self.store.state()
        self.assertEqual(state["users"]["bob"]["access"]["chains"], [])
        self.assertGreater(state["nodes"][self.exit2]["desired"], exit2_gen_before)
        self.assertNotIn(state["users"]["bob"]["uuid"], self.poll(self.exit2)["users"])
        # Recreating c2 with the same ident NEVER resurrects bob's grant.
        self.hub.chain("add", "c2", "USA2 via Seoul", "local", self.exit2)
        self.sync_all()
        self.assertEqual(self.store.state()["users"]["bob"]["access"]["chains"], [])
        self.assertNotIn(self.store.state()["users"]["bob"]["uuid"], self.poll(self.exit2)["users"])
        # Removing exit1 prunes exit1 from bob's granted nodes.
        self.hub.remove(self.exit1)
        self.assertEqual(self.store.state()["users"]["bob"]["access"]["nodes"], [])
        # Detaching exit2 prunes exit2 from a user who held exit2 directly.
        self.store.mutate_user("grant", "bob", nodes=[self.exit2])
        self.hub.exchange("detach", {"generation": 0}, self.peers[self.exit2])
        self.assertEqual(self.store.state()["users"]["bob"]["access"]["nodes"], [])

    def test_schema_validation_rejects_corrupted_access_entries(self):
        self.store.mutate_user("add", "bob")
        base = self.store.state()
        bad_states = []
        # Restricted owner
        s = copy.deepcopy(base)
        s["users"]["owner"]["access"] = {"mode": "restricted", "nodes": [], "chains": []}
        bad_states.append(s)
        # Unknown mode
        s = copy.deepcopy(base)
        s["users"]["bob"]["access"] = {"mode": "custom", "nodes": [], "chains": []}
        bad_states.append(s)
        # Extra key
        s = copy.deepcopy(base)
        s["users"]["bob"]["access"] = {"mode": "all", "extra": 1}
        bad_states.append(s)
        # Duplicate node
        s = copy.deepcopy(base)
        s["users"]["bob"]["access"] = {"mode": "restricted", "nodes": ["local", "local"], "chains": []}
        bad_states.append(s)
        # Unknown node / chain
        s = copy.deepcopy(base)
        s["users"]["bob"]["access"] = {"mode": "restricted", "nodes": ["f" * 48], "chains": []}
        bad_states.append(s)
        s = copy.deepcopy(base)
        s["users"]["bob"]["access"] = {"mode": "restricted", "nodes": [], "chains": ["nope"]}
        bad_states.append(s)
        for bad in bad_states:
            atomic_file(self.store.model / "state.json", render.encoded(bad))
            with self.assertRaises(ValueError):
                self.store.state()

    def test_subscription_alias_does_not_leak_hub_origin_to_empty_user(self):
        state = self.store.state()
        state["subscription"] = {
            "domain": "sub.example.com",
            "port": 443,
            "backend": "container",
            "identity": "proxy-stack-sub-" + "a" * 16,
        }
        self.store.commit(state, rules.bootstrap(), subscription=True)
        self.store.mutate_user("add", "empty")
        files = self.user_files("empty")
        clash = json.loads(files["clash.yaml"])
        self.assertIn("sub.example.com", clash["dns"]["fake-ip-filter"])
        for filename, content in files.items():
            self.assertNotIn("hub.example.com", content, filename)
            self.assertNotIn("usa1.example.com", content, filename)
            self.assertNotIn("usa2.example.com", content, filename)

    def test_cli_user_commands_and_verify_with_restricted_users(self):
        self.hub.chain("add", "c1", "USA1 via Seoul", "local", self.exit1)
        self.sync_all()

        def run_cli(*argv):
            out, err = io.StringIO(), io.StringIO()
            with patch.dict(os.environ, {"PROXY_STACK_DATA": str(self.store.root)}), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(list(argv))
            return code, out.getvalue(), err.getvalue()

        code, out, _ = run_cli("user", "add", "empty")
        self.assertEqual(code, 0)
        code, out, _ = run_cli("user", "add", "bob", "--chain", "c1")
        self.assertEqual(code, 0)
        code, out, _ = run_cli("user", "list")
        self.assertEqual(code, 0)
        listed = {row["name"]: row for row in json.loads(out)}
        self.assertEqual(listed["owner"]["access"], "all")
        self.assertEqual(listed["empty"], {"name": "empty", "access": "restricted", "nodes": [], "chains": []})
        self.assertEqual(listed["bob"], {"name": "bob", "access": "restricted", "nodes": [], "chains": ["c1"]})
        # Ensure no secret leaks in user list/access output.
        for user in self.store.state()["users"].values():
            self.assertNotIn(user["uuid"], out)
            self.assertNotIn(user["token"], out)
        code, out, _ = run_cli("user", "access", "bob")
        self.assertEqual(code, 0)
        detail = json.loads(out)
        self.assertEqual(detail["chains"][0]["name"], "USA1 via Seoul")
        self.assertEqual(run_cli("user", "grant", "bob", "--node", "local")[0], 0)
        self.assertEqual(run_cli("user", "deny", "bob", "--node", "local")[0], 0)
        self.assertEqual(run_cli("user", "set", "bob", "--all")[0], 0)
        self.assertEqual(run_cli("user", "deny", "bob", "--all")[0], 0)
        self.assertEqual(run_cli("user", "deny", "owner", "--all")[0], 1)
        self.assertEqual(run_cli("user", "revoke", "empty")[0], 0)
        # Verify passes cleanly with restricted users present.
        self.sync_all()
        directory = self.store.current()
        owner_token = self.store.state()["users"]["owner"]["token"]
        aliases = {}
        for clean, legacy, mime in asset_paths(owner_token):
            aliases[clean] = (directory / legacy, mime)
            aliases["/" + legacy] = (directory / legacy, mime)

        class FakeResponse(io.BytesIO):
            def __init__(self, body, mime, extra_headers=None):
                super().__init__(body)
                self.status = 200
                self._mime = mime
                self._headers = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                                 "X-Content-Type-Options": "nosniff"}
                if extra_headers:
                    self._headers.update(extra_headers)
                self.headers = self

            def get(self, key, default=None):
                return self._headers.get(key, default)

            def get_content_type(self):
                return self._mime

        import re as _re
        from proxy_stack.routes import UNIVERSAL_QUERY_ALLOWED, UNIVERSAL_QUERY_CLASH, UNIVERSAL_UA_CLASH, universal_path
        owner_uni = universal_path(owner_token)

        def fake_open(req, timeout=20):
            url = req if isinstance(req, str) else req.full_url
            path = url.removeprefix("https://hub.example.com")
            method = "GET" if isinstance(req, str) else getattr(req, "method", "GET")
            if path == owner_uni or path.startswith(owner_uni + "?"):
                query = path.split("?", 1)[1] if "?" in path else ""
                if "?" in path and not _re.fullmatch(UNIVERSAL_QUERY_ALLOWED, query):
                    import urllib.error
                    raise urllib.error.HTTPError(url, 404, "not found", None, None)
                ua = "" if isinstance(req, str) else (req.get_header("User-agent") or "")
                is_clash = bool(_re.fullmatch(UNIVERSAL_QUERY_CLASH, query)) or (
                    "?" not in path and bool(_re.search(UNIVERSAL_UA_CLASH, ua))
                )
                rel = "sub/" + owner_token + ("/clash.yaml" if is_clash else "/base64.txt")
                mime = "application/yaml" if is_clash else "text/plain"
                fname = "proxy-stack.yaml" if is_clash else "proxy-stack"
                body = b"" if method == "HEAD" else (directory / rel).read_bytes()
                return FakeResponse(body, mime, {
                    "Vary": "User-Agent", "profile-update-interval": "24",
                    "Content-Disposition": f'attachment; filename="{fname}"',
                })
            if path in aliases:
                file_path, mime = aliases[path]
                body = b"" if method == "HEAD" else file_path.read_bytes()
                return FakeResponse(body, mime)
            import urllib.error
            raise urllib.error.HTTPError(url, 404, "not found", None, None)

        with patch("proxy_stack.cli.urllib.request.build_opener") as build:
            build.return_value.open.side_effect = fake_open
            result = verify(self.store)
        self.assertEqual(result["http_verified"], 2 * len(asset_paths(owner_token)))
        self.assertGreaterEqual(result["universal_verified"], 11)

    def test_proxyctl_wrapper_matches_packaged_template(self):
        from importlib.resources import files
        template = files("proxy_stack").joinpath("templates/proxyctl").read_bytes()
        repo_root = Path(__file__).resolve().parent.parent
        wrapper = repo_root / "proxyctl"
        if wrapper.exists():
            self.assertEqual(
                hashlib.sha256(wrapper.read_bytes()).hexdigest(),
                hashlib.sha256(template).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
