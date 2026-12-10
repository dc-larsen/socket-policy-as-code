"""Offline tests for scripts/socket_policy.py. Run: python3 -m unittest discover -s tests"""

from __future__ import annotations

import argparse
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import socket_policy as sp  # noqa: E402


def policy(default: str | None = "high", **rules: str) -> dict:
    out: dict = {"policyRules": {k: {"action": v} for k, v in rules.items()}}
    if default is not None:
        out["policyDefault"] = default
    return out


class FakeClient:
    """Stands in for SocketClient: holds a live policy and merges POSTs like the API."""

    def __init__(self, live: dict, catalog: set[str] | None = None) -> None:
        self.live = json.loads(json.dumps(live))
        self.catalog = catalog if catalog is not None else {"malware", "telemetry", "troll", "didYouMean", "recentlyPublished"}
        self.org_slug = "test-org"
        self.posts: list[dict] = []
        self.drop_rule_on_post: str | None = None

    def get_custom(self) -> dict:
        return json.loads(json.dumps(self.live))

    def known_rule_names(self) -> set[str]:
        return set(self.catalog)

    def post(self, body: dict) -> None:
        self.posts.append(body)
        if "policyDefault" in body:
            self.live["policyDefault"] = body["policyDefault"]
        for name, rule in body.get("policyRules", {}).items():
            if name != self.drop_rule_on_post:
                self.live["policyRules"][name] = rule


class ValidateTests(unittest.TestCase):
    def test_valid(self) -> None:
        self.assertEqual(sp.validate(policy(telemetry="warn")), [])

    def test_bad_action_and_default(self) -> None:
        problems = sp.validate({"policyDefault": "extreme", "policyRules": {"troll": {"action": "block"}}})
        self.assertEqual(len(problems), 2)

    def test_extra_keys(self) -> None:
        self.assertTrue(sp.validate({"policyRules": {"troll": {"action": "warn", "note": "x"}}}))
        self.assertTrue(sp.validate({"policyRules": {}, "other": 1}))

    def test_empty(self) -> None:
        self.assertTrue(sp.validate({}))
        self.assertTrue(sp.validate([]))


class CompareTests(unittest.TestCase):
    def test_no_change(self) -> None:
        r = sp.compare(policy(troll="error"), policy(troll="error"))
        self.assertIsNone(r["default"])
        self.assertEqual(r["changes"], [])

    def test_changes_and_live_only(self) -> None:
        r = sp.compare(policy("high", troll="error"), policy("medium", troll="warn", malware="error"))
        self.assertEqual(r["default"], {"from": "medium", "to": "high"})
        self.assertEqual(r["changes"], [{"rule": "troll", "from": "warn", "to": "error"}])
        self.assertEqual(r["live_only"], ["malware"])

    def test_default_keyword_is_not_a_change(self) -> None:
        self.assertIsNone(sp.compare(policy("default"), policy("medium"))["default"])

    def test_render_markdown(self) -> None:
        r = sp.compare(policy(troll="error"), policy(troll="warn"))
        text = sp.render(r, True, "Plan")
        self.assertIn("| `troll` | warn | error |", text)


class NormalizeTests(unittest.TestCase):
    def test_sorts_and_reshapes(self) -> None:
        out = sp.normalize({"securityPolicyDefault": "low", "securityPolicyRules": {"b": {"action": "warn"}, "a": {"action": "error"}}})
        self.assertEqual(list(out["policyRules"]), ["a", "b"])
        self.assertEqual(out["policyDefault"], "low")


class CommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.file = Path(self.tmp.name) / "policy" / "security-policy.json"
        self.file.parent.mkdir()
        self.patch_file = mock.patch.object(sp, "POLICY_FILE", self.file)
        self.patch_file.start()

    def tearDown(self) -> None:
        self.patch_file.stop()
        self.tmp.cleanup()

    def run_cmd(self, func, client: FakeClient, **kwargs) -> int:
        with mock.patch.object(sp, "client_from_env", return_value=client), mock.patch("sys.stdout", new_callable=io.StringIO):
            return func(argparse.Namespace(markdown=False, **kwargs))

    def test_apply_skips_post_when_in_sync(self) -> None:
        sp.write_policy(policy(troll="error"), self.file)
        client = FakeClient(policy(troll="error", malware="error"))
        self.assertEqual(self.run_cmd(sp.cmd_apply, client), 0)
        self.assertEqual(client.posts, [])

    def test_apply_posts_and_verifies(self) -> None:
        sp.write_policy(policy(troll="error", telemetry="monitor"), self.file)
        client = FakeClient(policy(troll="warn"))
        self.assertEqual(self.run_cmd(sp.cmd_apply, client), 0)
        self.assertEqual(len(client.posts), 1)
        self.assertEqual(client.live["policyRules"]["telemetry"], {"action": "monitor"})

    def test_apply_fails_when_verify_mismatches(self) -> None:
        sp.write_policy(policy(troll="error"), self.file)
        client = FakeClient(policy(troll="warn"))
        client.drop_rule_on_post = "troll"
        self.assertEqual(self.run_cmd(sp.cmd_apply, client), 1)

    def test_apply_rejects_unknown_rule(self) -> None:
        sp.write_policy(policy(notARule="error"), self.file)
        client = FakeClient(policy())
        with self.assertRaises(sp.PolicyError):
            self.run_cmd(sp.cmd_apply, client)
        self.assertEqual(client.posts, [])

    def test_plan_makes_no_writes(self) -> None:
        sp.write_policy(policy(troll="error"), self.file)
        client = FakeClient(policy(troll="warn"))
        self.assertEqual(self.run_cmd(sp.cmd_plan, client), 0)
        self.assertEqual(client.posts, [])

    def test_pull_writes_live(self) -> None:
        client = FakeClient(policy("medium", malware="error"))
        self.assertEqual(self.run_cmd(sp.cmd_pull, client), 0)
        self.assertEqual(json.loads(self.file.read_text()), policy("medium", malware="error"))

    def test_invalid_file_raises(self) -> None:
        self.file.write_text("{not json")
        with self.assertRaises(sp.PolicyError):
            sp.load_policy(self.file)


class RetryTests(unittest.TestCase):
    def test_retries_then_succeeds(self) -> None:
        client = sp.SocketClient("t", "org")
        ok = mock.MagicMock()
        ok.__enter__.return_value = io.BytesIO(b'{"ok": true}')
        err = urllib.error.HTTPError("u", 503, "busy", {"Retry-After": "0"}, io.BytesIO(b"busy"))  # type: ignore[arg-type]
        with mock.patch("urllib.request.urlopen", side_effect=[err, ok]) as urlopen, mock.patch("time.sleep"):
            self.assertEqual(client.request("GET", "https://example.invalid"), {"ok": True})
        self.assertEqual(urlopen.call_count, 2)

    def test_409_explains_policies(self) -> None:
        client = sp.SocketClient("t", "org")
        err = urllib.error.HTTPError("u", 409, "conflict", {}, io.BytesIO(b"moved"))  # type: ignore[arg-type]
        with mock.patch("urllib.request.urlopen", side_effect=err):
            with self.assertRaises(sp.PolicyError) as ctx:
                client.request("POST", "https://example.invalid", {})
        self.assertIn("Policies", str(ctx.exception))

    def test_auth_header_has_trailing_colon(self) -> None:
        client = sp.SocketClient("abc", "org")
        self.assertEqual(client._auth, "Basic " + __import__("base64").b64encode(b"abc:").decode())


if __name__ == "__main__":
    unittest.main()
