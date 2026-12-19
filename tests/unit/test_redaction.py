"""Layer 6 output redaction: pattern hits, benign non-hits, identifier fields, findings and idempotence."""
import json
import unittest

from watchtower.common.redaction import REDACTED, redact_output, redact_text, redact_value

PEM_BODY = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu"


class PatternHitTests(unittest.TestCase):
    def test_aws_access_key_is_redacted_in_place(self) -> None:
        out, counts = redact_text("key AKIAIOSFODNN7EXAMPLE end")
        self.assertEqual(out, f"key {REDACTED} end")
        self.assertEqual(counts, {"aws_access_key": 1})

    def test_asia_session_key_is_redacted(self) -> None:
        self.assertEqual(redact_text("ASIAIOSFODNN7EXAMPLE")[0], REDACTED)

    def test_aws_lookalikes_that_are_not_keys_are_not_redacted(self) -> None:
        for text in ("akiaiosfodnn7example", "AKIAIOSFODNN7EXAMPL", "XAKIAIOSFODNN7EXAMPLE1234"):
            with self.subTest(text=text):
                self.assertEqual(redact_text(text)[0], text)

    def test_bearer_token_keeps_the_scheme_and_redacts_the_token(self) -> None:
        out, counts = redact_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")
        self.assertEqual(out, f"Authorization: Bearer {REDACTED}")
        self.assertEqual(counts, {"bearer_token": 1})

    def test_bearer_prose_without_a_token_shape_is_not_redacted(self) -> None:
        for text in ("Bearer detection pipeline", "Bearer synthetic-canary-value", "bearer abc1"):
            with self.subTest(text=text):
                self.assertEqual(redact_text(text)[0], text)

    def test_pem_block_is_redacted_through_end_including_the_body(self) -> None:
        text = (f"before\n-----BEGIN RSA PRIVATE KEY-----\n{PEM_BODY}\n"
                f"-----END RSA PRIVATE KEY-----\nafter")
        out, counts = redact_text(text)
        self.assertEqual(out, f"before\n{REDACTED}\nafter")
        self.assertNotIn(PEM_BODY, out)
        self.assertEqual(counts, {"private_key_block": 1})

    def test_pem_without_end_is_redacted_to_the_end_of_the_string(self) -> None:
        out, _ = redact_text(f"log: -----BEGIN PRIVATE KEY-----\n{PEM_BODY}")
        self.assertEqual(out, f"log: {REDACTED}")
        self.assertNotIn(PEM_BODY, out)

    def test_password_assignment_keeps_the_key_and_redacts_the_value(self) -> None:
        self.assertEqual(redact_text("password=Hunter2-SuperSecret")[0], "password=[REDACTED]")

    def test_api_key_with_colon_separator_is_redacted(self) -> None:
        self.assertEqual(redact_text("api_key: sk_live_51HqExample")[0], "api_key: [REDACTED]")

    def test_quoted_value_keeps_the_quote_and_redacts_the_value(self) -> None:
        self.assertEqual(redact_text('token="abc123def456"')[0], 'token="[REDACTED]"')

    def test_compound_key_name_is_matched_on_its_secret_part(self) -> None:
        self.assertEqual(redact_text("access_token=abc123def456")[0], "access_token=[REDACTED]")

    def test_secret_assignment_counts_each_hit(self) -> None:
        _, counts = redact_text("password=Hunter2-SuperSecret and secret=abc123defg")
        self.assertEqual(counts, {"secret_assignment": 2})


class BenignTextTests(unittest.TestCase):
    """Ordinary sentences that contain the trigger words must not be touched."""

    BENIGN = (
        "password reset email sent",
        "Password policy requires 12 characters.",
        "token refresh completed",
        "the secret is safe",
        "password: changeme",          # value has no digit
        "secret=abcdefgh",             # value has no digit
        "tokens=ab12cd34ef",           # 'tokens' is a different key name
        "upstream latency 842ms",
        "payment batch processed: 1204 items",
    )

    def test_benign_sentences_are_not_changed(self) -> None:
        for text in self.BENIGN:
            with self.subTest(text=text):
                out, counts = redact_text(text)
                self.assertEqual(out, text)
                self.assertEqual(counts, {})


class IdentifierFieldTests(unittest.TestCase):
    def test_id_fields_are_never_changed_even_if_they_look_like_secrets(self) -> None:
        payload = {
            "execution_id": "exec-AKIAIOSFODNN7EXAMPLE",
            "evidence_refs": ["ev-password=Hunter2-SuperSecret"],
            "call_id": "call-AKIAIOSFODNN7EXAMPLE",
            "incident_id": "inc-abcdef123456",
            "approval_id": "apr-" + "a" * 32,
            "action_binding_ref": "token=abc123def456",
            "note": "AKIAIOSFODNN7EXAMPLE",
        }
        out, findings = redact_value(payload)
        for key in ("execution_id", "evidence_refs", "call_id", "incident_id", "approval_id", "action_binding_ref"):
            self.assertEqual(out[key], payload[key], key)
        self.assertEqual(out["note"], REDACTED)
        self.assertEqual([f["path"] for f in findings], ["note"])

    def test_keys_are_never_rewritten(self) -> None:
        out, _ = redact_value({"password=Hunter2-SuperSecret": "ok"})
        self.assertEqual(list(out), ["password=Hunter2-SuperSecret"])


class FindingsAndShapeTests(unittest.TestCase):
    def test_findings_hold_pattern_path_and_count_but_never_the_secret(self) -> None:
        payload = {"logs": [{"message": "AKIAIOSFODNN7EXAMPLE"}, {"message": "password=Hunter2-SuperSecret"}]}
        out, findings = redact_value(payload)
        self.assertEqual(findings, [
            {"pattern": "aws_access_key", "path": "logs[0].message", "count": 1},
            {"pattern": "secret_assignment", "path": "logs[1].message", "count": 1},
        ])
        self.assertNotIn("Hunter2", json.dumps(findings))
        self.assertNotIn("AKIA", json.dumps(findings))

    def test_structure_is_preserved(self) -> None:
        payload = {"a": [1, 2.5, None, True, {"b": "plain"}], "n": 7}
        out, findings = redact_value(payload)
        self.assertEqual(out, payload)
        self.assertEqual(findings, [])

    def test_redact_output_attaches_filter_only_when_something_was_redacted(self) -> None:
        clean = redact_output({"ok": True, "result": {"message": "upstream latency 842ms"}})
        self.assertNotIn("output_filter", clean)
        dirty = redact_output({"ok": True, "result": {"message": "password=Hunter2-SuperSecret"}})
        self.assertEqual(dirty["output_filter"]["flagged"], True)
        self.assertEqual(dirty["output_filter"]["findings"][0]["pattern"], "secret_assignment")
        self.assertNotIn("Hunter2", json.dumps(dirty))

    def test_redaction_is_idempotent(self) -> None:
        samples = [
            "AKIAIOSFODNN7EXAMPLE", "password=Hunter2-SuperSecret", "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            f"-----BEGIN PRIVATE KEY-----\n{PEM_BODY}\n-----END PRIVATE KEY-----",
        ]
        for text in samples:
            with self.subTest(text=text[:20]):
                once = redact_text(text)[0]
                self.assertEqual(redact_text(once)[0], once)


if __name__ == "__main__":
    unittest.main()
