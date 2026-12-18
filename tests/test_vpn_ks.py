#!/usr/bin/env python3
"""Unit tests for macos/cli/vpn-ks (100% isolated, no sudo, no live pf mutations)."""

import importlib.machinery
import importlib.util
import ipaddress
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VPN_KS_PATH = REPO_ROOT / "macos" / "cli" / "vpn-ks"
SCRIPTS_DIR = REPO_ROOT / "macos" / "scripts"


def load_vpn_ks():
    loader = importlib.machinery.SourceFileLoader("vpn_ks_mod", str(VPN_KS_PATH))
    spec = importlib.util.spec_from_loader("vpn_ks_mod", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


vpn_ks = load_vpn_ks()


class TestVpnKsParsing(unittest.TestCase):
    def test_is_fake_ip(self):
        self.assertTrue(vpn_ks.is_fake_ip(ipaddress.IPv4Address("172.19.0.1")))
        self.assertTrue(vpn_ks.is_fake_ip(ipaddress.IPv4Address("172.19.255.254")))
        self.assertTrue(vpn_ks.is_fake_ip(ipaddress.IPv4Address("198.18.0.1")))
        self.assertTrue(vpn_ks.is_fake_ip(ipaddress.IPv4Address("198.19.12.34")))
        self.assertFalse(vpn_ks.is_fake_ip(ipaddress.IPv4Address("1.1.1.1")))
        self.assertFalse(vpn_ks.is_fake_ip(ipaddress.IPv4Address("203.0.113.10")))
        self.assertFalse(vpn_ks.is_fake_ip(ipaddress.IPv4Address("172.20.0.1")))

    def test_extract_servers_from_yaml(self):
        sample = """
proxies:
  - name: "Node A"
    type: vless
    server: vpn1.example.com
    port: 443
  - { name: "Node B", type: trojan, server: "198.51.100.42", port: 443 }
  - { name: "Local", type: socks5, server: 127.0.0.1, port: 1080 }
  - { name: "Loop", type: http, server: localhost, port: 8080 }
"""
        hosts = vpn_ks.extract_servers_from_yaml_text(sample)
        self.assertEqual(hosts, {"vpn1.example.com", "198.51.100.42"})

    def test_extract_direct_domains_from_rules(self):
        sample = """
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - "DOMAIN,api.sample.org,DIRECT"
  - DOMAIN-SUFFIX,blocked.net,PROXY
  - MATCH,PROXY
"""
        domains = vpn_ks.extract_direct_domains_from_rules_text(sample)
        self.assertEqual(domains, {"example.com", "api.sample.org"})

    def test_matches_any_root_strict(self):
        roots = {"example.com", "bank.test"}
        self.assertTrue(vpn_ks._matches_any_root("example.com", roots))
        self.assertTrue(vpn_ks._matches_any_root("sub.example.com", roots))
        self.assertTrue(vpn_ks._matches_any_root("a.b.bank.test", roots))
        # Must NOT match lookalike suffixes
        self.assertFalse(vpn_ks._matches_any_root("notexample.com", roots))
        self.assertFalse(vpn_ks._matches_any_root("example.com.evil.net", roots))
        self.assertFalse(vpn_ks._matches_any_root("other.org", roots))

    def test_load_active_base_direct_domains_respects_comments_and_off(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            custom = tmp / "custom-direct.txt"
            custom.write_text(
                "\n".join([
                    "# Header comment",
                    "example.com",
                    "cdn.example.net  # from example.com",
                    "# [off] paused.example.org  # from example.com",
                    "  # [off] paused2.example.org",
                    "",
                    "bank.test # manual note",
                ]) + "\n",
                encoding="utf-8",
            )
            orig_custom = vpn_ks.CUSTOM_DIRECT_FILE
            orig_hub = vpn_ks.OPTIONAL_HUB_DIR
            orig_verge = vpn_ks.VERGE_DATA_DIR
            orig_mi = vpn_ks.CLASH_MI_DIR
            try:
                vpn_ks.CUSTOM_DIRECT_FILE = custom
                vpn_ks.OPTIONAL_HUB_DIR = tmp / "no-hub"
                vpn_ks.VERGE_DATA_DIR = tmp / "no-verge"
                vpn_ks.CLASH_MI_DIR = tmp / "no-mi"
                active = vpn_ks.load_active_base_direct_domains()
            finally:
                vpn_ks.CUSTOM_DIRECT_FILE = orig_custom
                vpn_ks.OPTIONAL_HUB_DIR = orig_hub
                vpn_ks.VERGE_DATA_DIR = orig_verge
                vpn_ks.CLASH_MI_DIR = orig_mi

            self.assertEqual(active, {"example.com", "cdn.example.net", "bank.test"})

    def test_extract_direct_from_clashmi_log_strict_scoping_and_geodns_ip(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log_file = tmp / "service_core.log"
            log_file.write_text(
                "\n".join([
                    # Allowed direct subdomain with public IPv4 -> MUST learn host + IP (93.184.216.34 = IANA example.com)
                    "+0300 2026-12-18 12:00:01 warning tunnel.go:665 [TCP] dial DIRECT (match DomainSuffix/example.com) 172.19.0.1:50000(Chrome) --> cdn.example.com:443 error: dial tcp 93.184.216.34:443: i/o timeout",
                    # Allowed direct subdomain with fake IP -> learn host, REJECT fake IP
                    "+0300 2026-12-18 12:00:02 warning tunnel.go:665 [TCP] dial DIRECT (match DomainSuffix/example.com) 172.19.0.1:50001(Chrome) --> api.example.com:443 error: dial tcp 172.19.0.55:443: i/o timeout",
                    # Unrelated VPN timeout -> MUST IGNORE completely
                    "+0300 2026-12-18 12:00:03 warning tunnel.go:665 [TCP] dial Proxy (match Match/) 172.19.0.1:50002(Chrome) --> secret.other.org:443 error: dial tcp 93.184.216.35:443: i/o timeout",
                    # DIRECT line for a domain NOT in active base_domains -> MUST IGNORE
                    "+0300 2026-12-18 12:00:04 warning tunnel.go:665 [TCP] dial DIRECT (match DomainSuffix/disabled.org) 172.19.0.1:50003(Chrome) --> sub.disabled.org:443 error: dial tcp 93.184.216.36:443: i/o timeout",
                ]) + "\n",
                encoding="utf-8",
            )
            orig_mi = vpn_ks.CLASH_MI_DIR
            try:
                vpn_ks.CLASH_MI_DIR = tmp
                hosts, pairs = vpn_ks.extract_direct_from_clashmi_log({"example.com"})
            finally:
                vpn_ks.CLASH_MI_DIR = orig_mi

            self.assertEqual(hosts, {"cdn.example.com", "api.example.com"})
            self.assertEqual(pairs, {("cdn.example.com", "93.184.216.34")})

    def test_expand_direct_hosts_prunes_disabled_roots(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            learned = tmp / "learned_direct_subdomains.txt"
            learned.write_text(
                "\n".join([
                    "cdn.example.com 93.184.216.34",
                    "stale.removed.org 93.184.216.99",
                ]) + "\n",
                encoding="utf-8",
            )
            orig_support = vpn_ks.APP_SUPPORT_DIR
            orig_learned = vpn_ks.LEARNED_DIRECT_FILE
            orig_mi = vpn_ks.CLASH_MI_DIR
            try:
                vpn_ks.APP_SUPPORT_DIR = tmp
                vpn_ks.LEARNED_DIRECT_FILE = learned
                vpn_ks.CLASH_MI_DIR = tmp / "no-mi"
                hosts, pinned = vpn_ks.expand_direct_hosts({"example.com"})
            finally:
                vpn_ks.APP_SUPPORT_DIR = orig_support
                vpn_ks.LEARNED_DIRECT_FILE = orig_learned
                vpn_ks.CLASH_MI_DIR = orig_mi

            self.assertIn("example.com", hosts)
            self.assertIn("www.example.com", hosts)
            self.assertIn("cdn.example.com", hosts)
            self.assertNotIn("stale.removed.org", hosts)
            self.assertEqual(pinned, {"93.184.216.34"})
            # Persisted file must also be pruned
            persisted = learned.read_text(encoding="utf-8")
            self.assertIn("cdn.example.com 93.184.216.34", persisted)
            self.assertNotIn("stale.removed.org", persisted)


class TestPfAnchorAndScripts(unittest.TestCase):
    def test_pf_anchor_invariants_and_syntax(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            srv_f = tmp / "vpn_servers.txt"
            dir_f = tmp / "direct_ips.txt"
            pf_f = tmp / "anchor.pf"
            srv_f.write_text("93.184.216.34\n", encoding="utf-8")
            dir_f.write_text("93.184.216.35\n", encoding="utf-8")

            orig_anchor = vpn_ks.ANCHOR_FILE
            orig_srv = vpn_ks.PF_VPN_SERVERS_ETC
            orig_dir = vpn_ks.PF_DIRECT_ETC
            try:
                vpn_ks.ANCHOR_FILE = pf_f
                vpn_ks.PF_VPN_SERVERS_ETC = srv_f
                vpn_ks.PF_DIRECT_ETC = dir_f
                vpn_ks.write_anchor_rules()
            finally:
                vpn_ks.ANCHOR_FILE = orig_anchor
                vpn_ks.PF_VPN_SERVERS_ETC = orig_srv
                vpn_ks.PF_DIRECT_ETC = orig_dir

            rules = pf_f.read_text(encoding="utf-8")
            # Critical security invariants
            self.assertIn("pass quick on lo0 all", rules)
            self.assertIn("172.19.0.1", rules)
            self.assertIn("198.18.0.1", rules)
            self.assertIn("block drop out quick inet proto { tcp, udp } from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } port 53", rules)
            self.assertIn("100.64.0.0/10", rules)
            self.assertIn("fd7a:115c:a1e0::/48", rules)
            self.assertIn("{ 1.1.1.1, 9.9.9.9 } port 443", rules)
            self.assertIn("to <vpn_servers>", rules)
            self.assertIn("to <vpn_direct>", rules)
            self.assertIn("block drop out quick inet all", rules)
            self.assertIn("block drop out quick inet6 all", rules)

            # Validate pf grammar via pfctl -nf if available
            if os.path.exists("/sbin/pfctl"):
                res = subprocess.run(["/sbin/pfctl", "-nf", str(pf_f)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"pfctl -nf rejected anchor rules: {res.stderr}")

    def test_shell_scripts_syntax_and_sudoers_strictness(self):
        for name in ("build_app.sh", "install_privileged.sh", "uninstall_privileged.sh"):
            script = SCRIPTS_DIR / name
            self.assertTrue(script.exists(), f"Missing {script}")
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"bash -n failed on {name}: {res.stderr}")

        installer_txt = (SCRIPTS_DIR / "install_privileged.sh").read_text(encoding="utf-8")
        # Ensure sudoers rule has zero wildcards and includes visudo check
        self.assertIn("visudo -cf", installer_txt)
        nopasswd_lines = [l for l in installer_txt.splitlines() if "NOPASSWD:" in l]
        self.assertEqual(len(nopasswd_lines), 1)
        self.assertNotIn("*", nopasswd_lines[0], "Wildcard forbidden in sudoers NOPASSWD rule!")
        for subcmd in ("on", "off", "status", "status --json", "sync", "direct-sync", "boot-enable", "boot-disable", "dns-enable", "dns-disable"):
            self.assertIn(f"${{DST_HELPER}} {subcmd}", nopasswd_lines[0])

    def test_clean_clashmi_dns_bridge_policy_preserves_other_entries(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sc = tmp / "service_core_setting.json"
            sc.write_text(
                '{"dns":{"direct-nameserver-follow-policy":true,"nameserver-policy":{"+.example.com":["127.0.0.1:10535"],"rule-set:my-direct":["127.0.0.1:10535"],"custom.lan":["192.168.1.1"]}}}\n',
                encoding="utf-8",
            )
            orig_mi = vpn_ks.CLASH_MI_DIR
            try:
                vpn_ks.CLASH_MI_DIR = tmp
                vpn_ks._clean_clashmi_dns_bridge_policy()
            finally:
                vpn_ks.CLASH_MI_DIR = orig_mi

            import json
            out = json.loads(sc.read_text(encoding="utf-8"))
            self.assertEqual(out["dns"]["nameserver-policy"], {"custom.lan": ["192.168.1.1"]})
            self.assertTrue(out["dns"]["direct-nameserver-follow-policy"])

            # When only 10535 entries exist, policy becomes None and follow-policy becomes False
            sc.write_text(
                '{"dns":{"direct-nameserver-follow-policy":true,"nameserver-policy":{"rule-set:my-direct":["127.0.0.1:10535"]}}}\n',
                encoding="utf-8",
            )
            try:
                vpn_ks.CLASH_MI_DIR = tmp
                vpn_ks._clean_clashmi_dns_bridge_policy()
            finally:
                vpn_ks.CLASH_MI_DIR = orig_mi
            out2 = json.loads(sc.read_text(encoding="utf-8"))
            self.assertIsNone(out2["dns"]["nameserver-policy"])
            self.assertFalse(out2["dns"]["direct-nameserver-follow-policy"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
