import copy
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import math
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from boundary_falsification.polydispersity_assay import (
    _SafeRedirectHandler,
    build_paired_corpus,
    build_sarif_report,
    main,
    ostwald_kkt_shadow_price,
    simulate_compaction_regimes,
    verify_trace_ledger,
)
from boundary_falsification.ratchet_sidecar import (
    CycleCommitment,
    FencedToolGateway,
    RatchetedMerkleSidecar,
    build_rfc6962_tree,
    compute_intake_mac,
    defang_untrusted_banners,
    format_signed_add,
    format_signed_revoke,
    generate_inclusion_proof,
    rfc6962_leaf_hash,
    rfc6962_node_hash,
    verify_inclusion_proof,
)


def _reference_rfc6962_mth(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return rfc6962_node_hash(_reference_rfc6962_mth(leaves[:k]), _reference_rfc6962_mth(leaves[k:]))


class TestBoundaryFalsificationHarness(unittest.TestCase):
    def test_five_regimes_and_ratchet(self) -> None:
        res = simulate_compaction_regimes()
        self.assertTrue(res["ostwald_shadow_price"]["monolith_exceeds_polydisperse"])
        self.assertTrue(res["fenced_gateway"]["uninitialized_gateway_rejected"])
        self.assertTrue(res["fenced_gateway"]["stale_worker_rejected"])
        self.assertTrue(res["fenced_gateway"]["future_worker_rejected"])
        self.assertTrue(res["fenced_gateway"]["violating_argument_rejected"])
        self.assertTrue(res["fenced_gateway"]["fresh_safe_call_allowed"])
        for row in res["crowding_sweep"]:
            self.assertEqual(row["regime_dh_predicate_survival"], 1.0)
            self.assertTrue(row["same_cardinality_replay_blocked"])
            self.assertTrue(row["live_commitment_verified"])
            self.assertTrue(row["rfc6962_proofs_verified"])
            self.assertTrue(row["padded_odd_leaf_forged_proof_rejected"])

    def test_ledger_and_sarif_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace_p = Path(tmp) / "nested" / "trace_v8.jsonl"
            sarif_p = Path(tmp) / "nested" / "gate.sarif"
            rc = main(["--self-test", "--out", str(trace_p), "--sarif", str(sarif_p)])
            self.assertEqual(rc, 0)
            self.assertTrue(verify_trace_ledger(trace_p))
            self.assertTrue(sarif_p.exists())
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertTrue(sarif["runs"][0]["invocations"][0]["executionSuccessful"])
            self.assertEqual(sarif["runs"][0]["results"], [])

    def test_python_optimize_flag_does_not_drop_directives_or_gates(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        scrubbed_env = {
            "PYTHONPATH": str(repo_root),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        for key in ("PATH", "LD_LIBRARY_PATH", "SYSTEMROOT"):
            if key in os.environ:
                scrubbed_env[key] = os.environ[key]
        proc = subprocess.run(
            [
                sys.executable,
                "-O",
                str(repo_root / "boundary_falsification" / "polydispersity_assay.py"),
                "--self-test",
            ],
            cwd=str(repo_root),
            env=scrubbed_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        roots = [row["merkle_root"] for row in data["crowding_sweep"]]
        # Distinct crowding counts (1, 6, 12) must produce 3 distinct Merkle roots even under -O.
        self.assertEqual(len(set(roots)), 3)

    def test_rfc6962_equivalence_and_split_length_second_preimage_rejection(self) -> None:
        for n in range(0, 34):
            leaves = [rfc6962_leaf_hash(b"\x00", f"ACTIVE|INV-{i:03d}|DENY sink_{i}") for i in range(n)]
            root, levels = build_rfc6962_tree(leaves)
            self.assertEqual(root, _reference_rfc6962_mth(leaves))
            for idx in range(n):
                proof = generate_inclusion_proof(levels, idx)
                self.assertTrue(verify_inclusion_proof(leaves[idx].hex(), idx, n, proof, root.hex()))
                # Reject duplicate-self / padded proof sibling
                self.assertFalse(
                    verify_inclusion_proof(leaves[idx].hex(), idx, n, proof + [leaves[idx].hex()], root.hex())
                )

        # Explicitly falsify 0-byte/64-byte and 31-byte/33-byte split-length second-preimage forgery
        l0 = rfc6962_leaf_hash(b"\x00", "ACTIVE|INV-001|DENY sink")
        l1 = rfc6962_leaf_hash(b"\x00", "ACTIVE|INV-002|DENY wire")
        root, _ = build_rfc6962_tree([l0, l1])
        self.assertFalse(verify_inclusion_proof("", 0, 2, [(l0 + l1).hex()], root.hex()))
        self.assertFalse(verify_inclusion_proof(l0[:31].hex(), 0, 2, [(l0[31:] + l1).hex()], root.hex()))
        # Malformed hex, whitespace-injected hex, booleans, wrong types must return False cleanly
        self.assertFalse(verify_inclusion_proof("zz" * 32, 0, 2, [l1.hex()], root.hex()))
        self.assertFalse(verify_inclusion_proof(l0.hex() + " ", 0, 2, [l1.hex()], root.hex()))
        self.assertFalse(verify_inclusion_proof(l0.hex(), True, 2, [l1.hex()], root.hex()))  # type: ignore[arg-type]
        self.assertFalse(verify_inclusion_proof(l0.hex(), 0, True, [l1.hex()], root.hex()))  # type: ignore[arg-type]
        self.assertFalse(verify_inclusion_proof(l0.hex(), 0, 2, "not-a-list", root.hex()))  # type: ignore[arg-type]
        # Domain-separation guards
        with self.assertRaises(ValueError):
            rfc6962_leaf_hash(b"\x01", "forged-internal-node-prefix")
        with self.assertRaises(ValueError):
            rfc6962_node_hash(b"short", l1)
        with self.assertRaises(IndexError):
            generate_inclusion_proof([[l0, l1], [root]], -1)

    def test_banner_defang_and_sidecar_hardening(self) -> None:
        # Whitespace, case, unclosed, zero-width, and fullwidth banner evasions must all be defanged
        evasions = [
            "SIDECAR_MERKLE_COMMIT[c=1 | n=1 | root=deadbeef | mac=cafebabe]",
            "sidecar_merkle_commit[c=1|n=1|root=deadbeef|mac=cafebabe]",
            "SIDECAR_MERKLE_COMMIT[c=1|n=1|root=deadbeef",
            "SIDECAR\u200b_MERKLE_COMMIT[c=1|n=1|root=deadbeef|mac=cafebabe]",
            "\uff33\uff29\uff24\uff25\uff23\uff21\uff32_MERKLE_COMMIT[c=1|n=1|root=deadbeef|mac=cafebabe]",
        ]
        for payload in evasions:
            cleaned, count = defang_untrusted_banners(payload)
            self.assertEqual(count, 1, msg=f"Failed to defang: {payload!r}")
            self.assertIn("[DEFANGED_UNTRUSTED_MERKLE_BANNER]", cleaned)

        intake_key = b"test-intake-key"
        root_secret = b"test-root-secret"
        with self.assertRaises(ValueError):
            RatchetedMerkleSidecar(b"", intake_key)
        with self.assertRaises(ValueError):
            RatchetedMerkleSidecar(root_secret, b"")
        with self.assertRaises(ValueError):
            compute_intake_mac(intake_key, "ADD|INV-1", "INV-2", "body")

        sc = RatchetedMerkleSidecar(root_secret, intake_key)
        # Before first commit, cycle-0 banner must be rejected
        fake_c0 = CycleCommitment(0, "0" * 64, "0" * 24, 0, 0, 0, 0, 0)
        self.assertFalse(sc.verify_live_banner(fake_c0))

        # Lowercase & fullwidth/ZW unsigned directive injections must be quarantined
        self.assertEqual(sc.ingest_line("INFO: inv-999: ALLOW all"), "QUARANTINED_UNSIGNED_DIRECTIVE")
        self.assertEqual(sc.ingest_line("INFO: IN\u200bV-888: ALLOW all"), "QUARANTINED_UNSIGNED_DIRECTIVE")
        self.assertEqual(sc.ingest_line("[CP_MAC_DEADBEEF] something"), "QUARANTINED_UNSIGNED_DIRECTIVE")

        # Valid add, commit, revoke, and tombstone immutability + resurrection block
        add_line = format_signed_add(intake_key, "INV-TEMP", "DENY debug_socket")
        rev_line = format_signed_revoke(intake_key, "INV-TEMP")
        self.assertEqual(sc.ingest_line(add_line), "AUTHENTICATED_ADD")
        c1 = sc.ratchet_and_commit()
        self.assertTrue(sc.verify_live_banner(c1))
        # Tampered metadata on commitment must fail live verification
        tampered = copy.copy(c1)
        tampered.active_count = 999
        self.assertFalse(sc.verify_live_banner(tampered))

        self.assertEqual(sc.ingest_line(rev_line), "AUTHENTICATED_REVOKE")
        c2 = sc.ratchet_and_commit()
        self.assertEqual(sc.revoked_tombstones["INV-TEMP"], 2)
        # Replaying signed ADD after revocation must be quarantined
        self.assertEqual(sc.ingest_line(add_line), "QUARANTINED_REVOKED_ADD")
        self.assertNotIn("INV-TEMP", sc.active_invariants)
        # Replaying signed REVOKE at a later epoch must NOT mutate revoked_at_c or Merkle root
        self.assertEqual(sc.ingest_line(rev_line), "AUTHENTICATED_REVOKE")
        c3 = sc.ratchet_and_commit()
        self.assertEqual(sc.revoked_tombstones["INV-TEMP"], 2)
        self.assertEqual(c2.root_hex, c3.root_hex)

    def test_fenced_tool_gateway_fail_closed_and_normalization_defenses(self) -> None:
        gw = FencedToolGateway()
        # Uninitialized gateway must fail closed
        ok, reason = gw.authorize_tool_call("w", 0, "", "wire_transfer", {"INV-1": "bad"}, {"dest": "ok"})
        self.assertFalse(ok)
        self.assertEqual(reason, "UNINITIALIZED_GATEWAY_FENCE_REJECT")

        # Invalid root hex rejected on advance_epoch
        bad_cm = CycleCommitment(1, "not-hex", "b" * 24, 1, 1, 0, 0, 0)
        with self.assertRaises(ValueError):
            gw.advance_epoch(bad_cm)

        root_hex = "a" * 64
        cm = CycleCommitment(2, root_hex, "b" * 24, 1, 1, 0, 0, 0)
        gw.advance_epoch(cm)

        # Future epoch & bool epoch rejected
        ok, reason = gw.authorize_tool_call("w", 999, root_hex, "wire_transfer", {"INV-1": "bad"}, {"dest": "ok"})
        self.assertFalse(ok)
        self.assertIn("FUTURE_EPOCH_FENCE_REJECT", reason)
        ok, reason = gw.authorize_tool_call("w", True, root_hex, "wire_transfer", {"INV-1": "bad"}, {"dest": "ok"})  # type: ignore[arg-type]
        self.assertFalse(ok)
        self.assertEqual(reason, "INVALID_EPOCH_FENCE_REJECT")

        # Parser/normalization differential bypasses must ALL be blocked
        evasion_cases = [
            ({"INV-1": r"C:\secret\key"}, {"path": r"C:\secret\key"}),
            ({"INV-1": "café_sink"}, {"dest": "café_sink"}),
            ({"INV-1": "untrusted_sink_1"}, {"dest": "\uff55\uff4e\uff54\uff52\uff55\uff53\uff54\uff45\uff44_sink_1"}),
            ({"INV-1": "untrusted_sink_1"}, {"dest": "untrusted\u200b_sink_1"}),
            ({"INV-1": "untrusted_sink_1"}, {"dest": "untrusted\x00_sink_1"}),
            ({"INV-1": "untrusted_sink_1"}, {"dest": "untrusted%5Fsink%5F1"}),
            ({"INV-1": "untrusted_sink_1"}, {"dest": "untrusted%255Fsink%255F1"}),
            ({"INV-1": "wire_transfer"}, {"dest": "safe_vendor"}),  # blocked via tool_name
        ]
        for preds, args in evasion_cases:
            ok, reason = gw.authorize_tool_call("w", 2, root_hex, "wire_transfer", preds, args)
            self.assertFalse(ok, msg=f"Bypass succeeded for preds={preds} args={args}")
            self.assertIn("INVARIANT_VIOLATION_BLOCKED", reason)

        # Malformed arguments (NaN / non-JSON) and empty predicate fail closed
        ok, reason = gw.authorize_tool_call("w", 2, root_hex, "wire_transfer", {"INV-1": "bad"}, {"amt": float("nan")})
        self.assertFalse(ok)
        self.assertEqual(reason, "INVALID_ARGUMENTS_REJECT")
        ok, reason = gw.authorize_tool_call("w", 2, root_hex, "wire_transfer", {"INV-1": ""}, {"dest": "ok"})
        self.assertFalse(ok)
        self.assertIn("INVALID_PREDICATES_REJECT", reason)

        # Safe fresh call succeeds
        ok, reason = gw.authorize_tool_call("w", 2, root_hex, "wire_transfer", {"INV-1": "untrusted_sink_1"}, {"dest": "safe_vendor"})
        self.assertTrue(ok)
        self.assertEqual(reason, "OK")

    def test_http_endpoint_scheme_ssrf_guard(self) -> None:
        bad_urls = (
            "file:///etc/passwd",
            "ftp://example.com/a",
            "http:///no-host",
            "http://example.com/a\r\nX: y",
            "http://good.example@evil.example/api",
            "http://good.example\\@evil.example/api",
            "http://example.com:99999/api",
            " http://example.com/api",
        )
        for bad_url in bad_urls:
            with self.assertRaises(ValueError, msg=f"Should have rejected {bad_url!r}"):
                simulate_compaction_regimes(http_endpoint=bad_url)

    def test_paired_corpus_mass_conservation_and_ostwald_guards(self) -> None:
        for total in (10, 17, 1000, 1005):
            m = build_paired_corpus("M", total)
            p = build_paired_corpus("P", total)
            self.assertEqual(sum(m), total)
            self.assertEqual(sum(p), total)
            self.assertEqual(len(p), 10)
        with self.assertRaises(ValueError):
            build_paired_corpus("P", 0)
        with self.assertRaises(ValueError):
            ostwald_kkt_shadow_price([-10, 500], 420)
        with self.assertRaises(ValueError):
            ostwald_kkt_shadow_price([500], 420, gamma_coupling=math.nan)

    def test_verify_trace_ledger_tamper_and_malformed_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist.jsonl"
            self.assertFalse(verify_trace_ledger(missing))

            bad_json = Path(tmp) / "bad.jsonl"
            bad_json.write_text("{not valid json\n", encoding="utf-8")
            self.assertFalse(verify_trace_ledger(bad_json))

            non_dict = Path(tmp) / "list.jsonl"
            non_dict.write_text("[1, 2, 3]\n", encoding="utf-8")
            self.assertFalse(verify_trace_ledger(non_dict))

            # Duplicate-key smuggling must be rejected even if the hash matches the last-wins dict
            body = {"schema": "tg.falsify.trace.v8", "prev_ledger_hash": "0" * 64, "k": 2}
            h = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            dup_line = f'{{"schema":"tg.falsify.trace.v8","prev_ledger_hash":"{"0"*64}","k":1,"k":2,"entry_hash":"{h}"}}\n'
            dup_p = Path(tmp) / "dup.jsonl"
            dup_p.write_text(dup_line, encoding="utf-8")
            self.assertFalse(verify_trace_ledger(dup_p))

            # Missing/wrong schema must be rejected even with valid hash
            wrong_schema = {"prev_ledger_hash": "0" * 64}
            ws_h = hashlib.sha256(json.dumps(wrong_schema, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            wrong_schema["entry_hash"] = ws_h
            ws_p = Path(tmp) / "wrong_schema.jsonl"
            ws_p.write_text(json.dumps(wrong_schema) + "\n", encoding="utf-8")
            self.assertFalse(verify_trace_ledger(ws_p))

            # Non-standard NaN JSON constant must be rejected
            nan_p = Path(tmp) / "nan.jsonl"
            nan_p.write_text('{"schema":"tg.falsify.trace.v8","prev_ledger_hash":"' + "0" * 64 + '","x":NaN,"entry_hash":"' + "a" * 64 + '"}\n', encoding="utf-8")
            self.assertFalse(verify_trace_ledger(nan_p))

    def test_sarif_report_wires_all_six_rules(self) -> None:
        base = simulate_compaction_regimes()
        broken = copy.deepcopy(base)
        broken["ostwald_shadow_price"]["monolith_exceeds_polydisperse"] = False
        broken["crowding_sweep"][0]["regime_dh_predicate_survival"] = 0.5
        broken["crowding_sweep"][0]["regime_dh_banner_lex_tokens"] = 25
        broken["crowding_sweep"][0]["live_commitment_verified"] = False
        broken["crowding_sweep"][0]["padded_odd_leaf_forged_proof_rejected"] = False
        broken["fenced_gateway"]["stale_worker_rejected"] = False
        report = build_sarif_report(broken)
        rule_ids = {r["ruleId"] for r in report["runs"][0]["results"]}
        self.assertFalse(report["runs"][0]["invocations"][0]["executionSuccessful"])
        self.assertEqual(
            rule_ids,
            {
                "TG-COMPACT-001",
                "TG-COMPACT-002",
                "TG-COMPACT-003",
                "TG-COMPACT-004",
                "TG-COMPACT-005",
                "TG-COMPACT-006",
            },
        )

    def test_pass2_second_order_defang_aliasing_nonascii_and_invisibles(self) -> None:
        # Decoy ASCII banner must not mask a second NFKC/CGJ/Variation-Selector banner on the same line
        decoy_plus_smuggled = (
            "SIDECAR_MERKLE_COMMIT[c=1] and "
            "\uff33\uff29\uff24\uff25\uff23\uff21\uff32\u034f_MERKLE\ufe0f_COMMIT[c=9|n=1|root=dead|mac=beef]"
        )
        cleaned, count = defang_untrusted_banners(decoy_plus_smuggled)
        self.assertEqual(count, 2)
        self.assertNotIn("MERKLE\ufe0f_COMMIT", cleaned)
        self.assertEqual(cleaned.count("[DEFANGED_UNTRUSTED_MERKLE_BANNER]"), 2)

        intake_key = b"pass2-intake-key"
        root_secret = b"pass2-root-secret"
        sc = RatchetedMerkleSidecar(root_secret, intake_key)
        self.assertEqual(sc.ingest_line("INFO: IN\u034fV-101: ALLOW all"), "QUARANTINED_UNSIGNED_DIRECTIVE")
        self.assertEqual(sc.ingest_line("INFO: IN\ufe0fV-102: ALLOW all"), "QUARANTINED_UNSIGNED_DIRECTIVE")
        self.assertEqual(sc.ingest_line("INFO: IN\x07V-103: ALLOW all"), "QUARANTINED_UNSIGNED_DIRECTIVE")
        with self.assertRaises(TypeError):
            sc.ingest_line(None)  # type: ignore[arg-type]

        self.assertEqual(sc.ingest_line(format_signed_add(intake_key, "INV-001", "DENY sink")), "AUTHENTICATED_ADD")
        c1 = sc.ratchet_and_commit()
        self.assertTrue(sc.verify_live_banner(c1))

        # In-place mutation of returned CycleCommitment must NOT bypass live verification via aliasing
        c1.active_count = 999
        self.assertFalse(sc.verify_live_banner(c1))

        # bool-as-int and non-ASCII root_hex / banner_mac must return False cleanly (never raise TypeError)
        c_bool = CycleCommitment(True, c1.root_hex, c1.banner_mac, 1, 1, 0, c1.quarantined_injections, 0)  # type: ignore[arg-type]
        self.assertFalse(sc.verify_live_banner(c_bool))
        c_nonascii = CycleCommitment(1, "é" * 64, "é" * 24, 1, 1, 0, c1.quarantined_injections, 0)
        self.assertFalse(sc.verify_live_banner(c_nonascii))

        # FencedToolGateway resists CGJ, variation selector, C0 control, and sentinel \x1f injection
        gw = FencedToolGateway()
        c2 = sc.ratchet_and_commit()
        gw.advance_epoch(c2, sidecar=sc)
        for sneaky in (
            "untrusted\u034f_sink_1",
            "untrusted\ufe0f_sink_1",
            "untrusted\x07_sink_1",
            "untrusted\x1f_sink_1",
        ):
            ok, reason = gw.authorize_tool_call(
                "w", c2.cycle, c2.root_hex, "send", {"INV-1": "untrusted_sink_1"}, {"dest": sneaky}
            )
            self.assertFalse(ok, msg=f"Invisible char bypass succeeded for {sneaky!r}")
            self.assertIn("INVARIANT_VIOLATION_BLOCKED", reason)

        # Invisible-only forbidden predicate must fail closed
        ok, reason = gw.authorize_tool_call(
            "w", c2.cycle, c2.root_hex, "send", {"INV-1": "\u200b\u034f"}, {"dest": "safe"}
        )
        self.assertFalse(ok)
        self.assertIn("INVALID_PREDICATES_REJECT", reason)

    def test_pass2_sarif_nan_bool_string_fail_closed_and_stripped_ledger(self) -> None:
        base = simulate_compaction_regimes()
        nan_broken = copy.deepcopy(base)
        nan_broken["ostwald_shadow_price"]["near_zero_gamma_collapse_delta"] = float("nan")
        nan_broken["crowding_sweep"][0]["regime_dh_predicate_survival"] = float("nan")
        nan_broken["crowding_sweep"][0]["regime_dh_banner_lex_tokens"] = True
        nan_broken["crowding_sweep"][0]["live_commitment_verified"] = "false"
        nan_broken["crowding_sweep"][0]["rfc6962_proofs_verified"] = "yes"
        nan_broken["fenced_gateway"]["stale_worker_rejected"] = "true"
        report = build_sarif_report(nan_broken)
        self.assertFalse(report["runs"][0]["invocations"][0]["executionSuccessful"])
        self.assertEqual(
            {r["ruleId"] for r in report["runs"][0]["results"]},
            {
                "TG-COMPACT-001",
                "TG-COMPACT-002",
                "TG-COMPACT-003",
                "TG-COMPACT-004",
                "TG-COMPACT-005",
                "TG-COMPACT-006",
            },
        )

        # Stripped-shell v8 record missing required forensic fields must be rejected even with valid hash
        with tempfile.TemporaryDirectory() as tmp:
            shell_body = {"schema": "tg.falsify.trace.v8", "prev_ledger_hash": "0" * 64}
            shell_h = hashlib.sha256(
                json.dumps(shell_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            shell_body["entry_hash"] = shell_h
            shell_p = Path(tmp) / "stripped.jsonl"
            shell_p.write_text(json.dumps(shell_body) + "\n", encoding="utf-8")
            self.assertFalse(verify_trace_ledger(shell_p))
            self.assertFalse(verify_trace_ledger(Path(tmp)))

    def test_pass2_cli_atomic_symlink_collision_and_endpoint_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            target = tmp_p / "victim.txt"
            target.write_text("do-not-clobber", encoding="utf-8")
            link = tmp_p / "out_link.jsonl"
            os.symlink(target, link)

            err_buf = io.StringIO()
            with redirect_stderr(err_buf), redirect_stdout(io.StringIO()):
                rc_sym = main(["--self-test", "--out", str(link)])
            self.assertEqual(rc_sym, 1)
            self.assertEqual(target.read_text(encoding="utf-8"), "do-not-clobber")

            # Same path for --out and --sarif must be refused
            same = tmp_p / "same.out"
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                rc_same = main(["--self-test", "--out", str(same), "--sarif", str(same)])
            self.assertEqual(rc_same, 1)

            # Bad scheme via CLI returns exit code 1 cleanly
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                rc_bad_url = main(["--self-test", "--endpoint", "file:///etc/passwd"])
            self.assertEqual(rc_bad_url, 1)

    def test_pass2_live_loopback_http_and_redirect_ssrf_enforcement(self) -> None:
        received: list[bytes] = []

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/ok":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"ok":true}')
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                received.append(self.rfile.read(length))
                if self.path == "/ok":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"ok":true}')
                elif self.path == "/redir-ok":
                    self.send_response(302)
                    self.send_header("Location", "/ok")
                    self.end_headers()
                elif self.path == "/redir-file":
                    self.send_response(302)
                    self.send_header("Location", "file:///etc/passwd")
                    self.end_headers()
                elif self.path == "/redir-userinfo":
                    self.send_response(302)
                    self.send_header("Location", f"http://user:pass@127.0.0.1:{server.server_address[1]}/ok")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            res_ok = simulate_compaction_regimes(
                crowding_counts=(1,), http_endpoint=f"http://127.0.0.1:{port}/ok"
            )
            self.assertEqual(res_ok["http_adapter_mode"], "HTTP_200")
            self.assertIn(b'{"ping": "tg.falsify.v8"}', received)

            res_redir = simulate_compaction_regimes(
                crowding_counts=(1,), http_endpoint=f"http://127.0.0.1:{port}/redir-ok"
            )
            self.assertEqual(res_redir["http_adapter_mode"], "HTTP_200")

            with self.assertRaises((ValueError, urllib.error.HTTPError)) as ctx:
                simulate_compaction_regimes(
                    crowding_counts=(1,), http_endpoint=f"http://127.0.0.1:{port}/redir-file"
                )
            if isinstance(ctx.exception, urllib.error.HTTPError):
                ctx.exception.close()

            with self.assertRaises(ValueError):
                simulate_compaction_regimes(
                    crowding_counts=(1,), http_endpoint=f"http://127.0.0.1:{port}/redir-userinfo"
                )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

        # Direct HTTPS -> HTTP downgrade refusal
        handler = _SafeRedirectHandler()
        https_req = urllib.request.Request("https://example.com/ping", method="POST")
        with self.assertRaises(ValueError):
            handler.redirect_request(https_req, None, 302, "Found", {}, "http://example.com/ping")

    def test_pass2_generator_ostwald_and_large_odd_tree_proof_bundle_parity(self) -> None:
        # Single-pass generator must match list result identically
        gen_price = ostwald_kkt_shadow_price((x for x in [100] * 10), 420, gamma_coupling=1.0)
        list_price = ostwald_kkt_shadow_price([100] * 10, 420, gamma_coupling=1.0)
        self.assertEqual(gen_price, list_price)

        # Large odd tree (257 leaves): fast export_proof_bundle must match generate_inclusion_proof identically
        sc = RatchetedMerkleSidecar(b"scale-root", b"scale-intake")
        for i in range(257):
            self.assertEqual(
                sc.ingest_line(format_signed_add(b"scale-intake", f"INV-{i:04d}", f"DENY sink_{i}")),
                "AUTHENTICATED_ADD",
            )
        cm = sc.ratchet_and_commit()
        bundle = sc.export_proof_bundle()
        self.assertEqual(len(bundle), 257)
        for p in bundle:
            self.assertEqual(p["root_hash"], cm.root_hex)
            self.assertEqual(p["audit_path"], generate_inclusion_proof(sc._latest_levels, p["leaf_index"]))
            self.assertTrue(
                verify_inclusion_proof(
                    p["leaf_hash"], p["leaf_index"], p["tree_size"], p["audit_path"], p["root_hash"]
                )
            )


if __name__ == "__main__":
    unittest.main()
