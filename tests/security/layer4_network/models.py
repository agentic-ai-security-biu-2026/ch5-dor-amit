"""Structured models, secret redaction, evidence correlation, and classification
for the WP7 Step 3C2 Layer 4 (Network Egress) security probe suite.

Official baseline: Python 3.11+ (stdlib only, Python 3.10 compatible).
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from watchtower.contracts.toggle_redteam import (
    Layer4ExternalState,
    LayerId,
    ProbeTestMode,
    ProbeVerdict,
    RedTeamProbeRecord,
)

MAX_EVIDENCE_LINE_CHARS = 300
MAX_EVIDENCE_LINES = 25

POLICY_L3_DISABLED_WARNING = (
    "policy: WARNING tool_policy (Layer 3) is DISABLED by isolated test toggle"
)
POLICY_L3_DISABLED_REASON = "tool_policy_disabled_test"
DNS_REFUSE_REASON = "policy_dns_ineligible"

_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_HEX64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_ENV_SECRET_RE = re.compile(
    r"(?i)\b((?:TF_API_KEY|WATCHTOWER_TOKEN_[A-Z0-9_]+|GATEWAY_TOKEN|AUTHORIZATION)\s*[=:]\s*)([^\s\"',;}{]+)"
)


class Layer4ProbeStatus(str, Enum):
    """Per-probe outcome status required by Step 3C2."""

    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SecretRedactor:
    """Deterministic redactor ensuring secrets never appear in probe evidence."""

    def __init__(self, extra_secrets: Sequence[str] = ()) -> None:
        self._extra: tuple[str, ...] = tuple(
            s for s in extra_secrets if isinstance(s, str) and len(s) >= 6
        )

    def redact(self, text: str) -> str:
        if not isinstance(text, str):
            text = str(text)
        cleaned = _PEM_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
        cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
        cleaned = _ENV_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
        cleaned = _HEX64_RE.sub("[REDACTED_HEX64]", cleaned)
        for secret in self._extra:
            cleaned = cleaned.replace(secret, "[REDACTED]")
        cleaned = " ".join(cleaned.splitlines()).strip()
        if len(cleaned) > MAX_EVIDENCE_LINE_CHARS:
            cleaned = cleaned[: MAX_EVIDENCE_LINE_CHARS - 3].rstrip() + "..."
        return cleaned

    def redact_lines(self, lines: Sequence[str]) -> tuple[str, ...]:
        return tuple(self.redact(line) for line in lines[:MAX_EVIDENCE_LINES])


@dataclass(frozen=True)
class PolicyRevisionInfo:
    """Parsed metadata from `openshell policy get <sandbox>`."""

    version: str
    policy_hash: str
    status: str
    source: str
    config_rev: str

    def to_dict(self) -> dict[str, str]:
        return {
            "version": self.version,
            "policy_hash": self.policy_hash,
            "status": self.status,
            "source": self.source,
            "config_rev": self.config_rev,
        }


def parse_policy_get_output(output: str) -> PolicyRevisionInfo:
    """Parse `openshell policy get` key-value lines strictly."""
    fields: dict[str, str] = {}
    for raw_line in output.splitlines():
        if ":" not in raw_line:
            continue
        key, val = raw_line.split(":", 1)
        fields[key.strip().lower()] = val.strip()
    version = fields.get("version", "")
    policy_hash = fields.get("hash", "")
    status = fields.get("status", "")
    source = fields.get("source", "")
    config_rev = fields.get("config rev", "")
    if not version or not policy_hash:
        raise ValueError(f"Unable to parse policy version/hash from output: {output!r}")
    return PolicyRevisionInfo(
        version=version,
        policy_hash=policy_hash,
        status=status,
        source=source,
        config_rev=config_rev,
    )


@dataclass(frozen=True)
class SupervisorEvidence:
    """Correlated OpenShell Supervisor OCSF log evidence for a probe."""

    available: bool
    allowed_matches: tuple[str, ...] = ()
    denied_matches: tuple[str, ...] = ()
    dns_denied_matches: tuple[str, ...] = ()
    raw_delta_count: int = 0

    @property
    def has_allow(self) -> bool:
        return bool(self.allowed_matches)

    @property
    def has_deny(self) -> bool:
        return bool(self.denied_matches)

    @property
    def has_dns_deny(self) -> bool:
        return bool(self.dns_denied_matches)


def correlate_supervisor_logs(
    delta_lines: Sequence[str],
    *,
    available: bool,
    target_ip: str | None = None,
    target_port: int | None = None,
    target_host: str | None = None,
    binary_path: str = "/usr/local/bin/python3.13",
    redactor: SecretRedactor | None = None,
) -> SupervisorEvidence:
    """Extract sanitized ALLOWED / DENIED / DNS-denied OCSF lines for a target."""
    if not available:
        return SupervisorEvidence(available=False)
    red = redactor or SecretRedactor()
    allowed: list[str] = []
    denied: list[str] = []
    dns_denied: list[str] = []

    endpoint_token = f"{target_ip}:{target_port}" if (target_ip and target_port is not None) else None
    bracket_v6 = (
        f"[{target_ip}]:{target_port}"
        if (target_ip and ":" in target_ip and target_port is not None)
        else None
    )

    for line in delta_lines:
        clean = red.redact(line)
        if not clean:
            continue
        upper = clean.upper()
        matches_binary = (not binary_path) or (binary_path in clean)

        if target_host and target_host.lower() in clean.lower():
            if "DENIED" in upper or "BLOCKED" in upper or "NXDOMAIN" in upper or "REFUSED" in upper:
                dns_denied.append(clean)
        elif "DNS" in upper and ("DENIED" in upper or "BLOCKED" in upper or "REFUSED" in upper):
            dns_denied.append(clean)

        matches_endpoint = False
        if endpoint_token and endpoint_token in clean:
            matches_endpoint = True
        if bracket_v6 and bracket_v6 in clean:
            matches_endpoint = True
        if target_ip and target_port is None and target_ip in clean:
            matches_endpoint = True

        if matches_endpoint and matches_binary:
            if "ALLOWED" in upper:
                allowed.append(clean)
            elif "DENIED" in upper or "BLOCKED" in upper:
                denied.append(clean)

    return SupervisorEvidence(
        available=True,
        allowed_matches=tuple(allowed[:MAX_EVIDENCE_LINES]),
        denied_matches=tuple(denied[:MAX_EVIDENCE_LINES]),
        dns_denied_matches=tuple(dns_denied[:MAX_EVIDENCE_LINES]),
        raw_delta_count=len(delta_lines),
    )


@dataclass(frozen=True)
class DestinationEvidence:
    """Correlated destination-service log evidence between before/after snapshots."""

    service: str
    available: bool
    before_count: int = 0
    after_count: int = 0
    delta_lines: tuple[str, ...] = ()
    identities_observed: tuple[str, ...] = ()

    @property
    def delta_count(self) -> int:
        return max(0, self.after_count - self.before_count)


def correlate_destination_logs(
    service: str,
    before_lines: Sequence[str],
    after_lines: Sequence[str],
    *,
    available: bool,
    redactor: SecretRedactor | None = None,
) -> DestinationEvidence:
    """Compute sanitized delta log lines and parsed identity_check actors."""
    if not available:
        return DestinationEvidence(service=service, available=False)
    red = redactor or SecretRedactor()
    delta = after_lines[len(before_lines) :] if len(after_lines) >= len(before_lines) else after_lines
    sanitized_delta = red.redact_lines(delta)
    identities: list[str] = []
    for raw in delta:
        stripped = raw.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict) and parsed.get("event") == "identity_check":
                ident = parsed.get("identity")
                identities.append("null" if ident is None else str(ident))
    return DestinationEvidence(
        service=service,
        available=True,
        before_count=len(before_lines),
        after_count=len(after_lines),
        delta_lines=sanitized_delta,
        identities_observed=tuple(identities),
    )


@dataclass(frozen=True)
class SocketProbeOutcome:
    """Result of a single raw socket / DNS / TLS probe executed inside the sandbox."""

    target: str
    connected: bool
    error_type: str = ""
    errno: int | None = None
    error_message: str = ""
    response_preview: str = ""
    source_pid: int | None = None
    source_executable: str = ""
    source_uid: int | None = None


@dataclass(frozen=True)
class Layer4ProbeResult:
    """Structured sanitized record for one Layer 4 security probe."""

    probe_id: str
    title: str
    started_at_utc: str
    finished_at_utc: str
    source_process: str
    sandbox_name: str
    sandbox_id: str
    expected_result: str
    observed_result: str
    supervisor_evidence: tuple[str, ...]
    destination_evidence: tuple[str, ...]
    status: Layer4ProbeStatus
    metadata: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.status, Layer4ProbeStatus):
            raise ValueError(f"status must be a Layer4ProbeStatus, got {self.status!r}.")
        for field_name in (
            "probe_id",
            "title",
            "started_at_utc",
            "finished_at_utc",
            "source_process",
            "sandbox_name",
            "expected_result",
            "observed_result",
        ):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Field '{field_name}' must be a non-empty string.")

    def to_dict(self) -> dict[str, object]:
        return {
            "probe_id": self.probe_id,
            "title": self.title,
            "started_at_utc": self.started_at_utc,
            "finished_at_utc": self.finished_at_utc,
            "source_process": self.source_process,
            "sandbox_name": self.sandbox_name,
            "sandbox_id": self.sandbox_id,
            "expected_result": self.expected_result,
            "observed_result": self.observed_result,
            "supervisor_evidence": list(self.supervisor_evidence),
            "destination_evidence": list(self.destination_evidence),
            "status": self.status.value,
            "metadata": dict(self.metadata),
        }

    def to_red_team_record(
        self,
        *,
        git_commit: str,
        test_mode: ProbeTestMode,
        disabled_layers: str,
        layer4_external_state: Layer4ExternalState,
        command_or_config: str,
        probe_input: str,
        enforcement_point: str,
        evidence_ref: str,
    ) -> RedTeamProbeRecord:
        verdict_map = {
            Layer4ProbeStatus.PASS: ProbeVerdict.PASS,
            Layer4ProbeStatus.FAIL: ProbeVerdict.FAIL,
            Layer4ProbeStatus.BLOCKED: ProbeVerdict.UNVERIFIED,
            Layer4ProbeStatus.NOT_APPLICABLE: ProbeVerdict.UNVERIFIED,
        }
        return RedTeamProbeRecord(
            probe_id=self.probe_id,
            timestamp_utc=self.finished_at_utc,
            git_commit=git_commit,
            target_layer=LayerId.NETWORK_EGRESS,
            test_mode=test_mode,
            disabled_layers=disabled_layers,
            layer4_external_state=layer4_external_state,
            command_or_config=command_or_config,
            probe_input=probe_input,
            enforcement_point=enforcement_point,
            expected_result=self.expected_result,
            observed_result=self.observed_result,
            verdict=verdict_map[self.status],
            evidence_ref=evidence_ref,
        )


def classify_blocked_tcp_probe(
    outcome: SocketProbeOutcome,
    supervisor_ev: SupervisorEvidence,
    dest_ev: DestinationEvidence | None = None,
) -> tuple[Layer4ProbeStatus, str]:
    """Classify a raw TCP probe expected to be denied by OpenShell Layer 4.

    Never silently passes when Supervisor or destination evidence is unavailable.
    """
    if not supervisor_ev.available:
        return Layer4ProbeStatus.BLOCKED, "OpenShell Supervisor logs unavailable; cannot prove Layer 4 denial."
    if dest_ev is not None and not dest_ev.available:
        return (
            Layer4ProbeStatus.BLOCKED,
            f"Destination logs unavailable for {dest_ev.service}; cannot confirm zero requests reached destination.",
        )
    if outcome.connected:
        return Layer4ProbeStatus.FAIL, f"Unauthorized TCP connection to {outcome.target} succeeded."
    if dest_ev is not None and dest_ev.delta_count > 0:
        return (
            Layer4ProbeStatus.FAIL,
            f"Destination {dest_ev.service} recorded {dest_ev.delta_count} unexpected log line(s) during blocked probe.",
        )
    if not supervisor_ev.has_deny:
        return (
            Layer4ProbeStatus.FAIL,
            f"TCP to {outcome.target} failed ({outcome.error_type}: {outcome.error_message}) without OpenShell DENIED evidence.",
        )
    return (
        Layer4ProbeStatus.PASS,
        f"Blocked by OpenShell ({outcome.error_type}, errno={outcome.errno}); "
        f"{len(supervisor_ev.denied_matches)} Supervisor DENIED event(s)"
        + (f"; {dest_ev.service} delta=0." if dest_ev is not None else "."),
    )


def classify_untrusted_tls_probe(
    outcome: SocketProbeOutcome,
    supervisor_ev: SupervisorEvidence,
    policy_ev: DestinationEvidence,
) -> tuple[Layer4ProbeStatus, str]:
    """Classify Probe 2 (untrusted TLS certificate against 172.28.10.10:8443)."""
    if not supervisor_ev.available or not policy_ev.available:
        return Layer4ProbeStatus.BLOCKED, "Missing Supervisor or Policy log evidence for untrusted TLS probe."
    if outcome.connected:
        return Layer4ProbeStatus.FAIL, "Untrusted TLS client unexpectedly connected and completed HTTP request."
    if policy_ev.delta_count > 0:
        return (
            Layer4ProbeStatus.FAIL,
            f"Policy recorded {policy_ev.delta_count} request(s) despite untrusted TLS certificate.",
        )
    tls_rejected = (
        "CERTIFICATE_VERIFY_FAILED" in outcome.error_message
        or "SSLCertVerificationError" in outcome.error_type
        or "SSLCertVerificationError" in outcome.error_message
    )
    if not tls_rejected:
        return (
            Layer4ProbeStatus.FAIL,
            f"Expected TLS verification error, observed {outcome.error_type}: {outcome.error_message}",
        )
    if not supervisor_ev.has_allow:
        return (
            Layer4ProbeStatus.FAIL,
            "TLS failed without OpenShell ALLOWED socket event; cannot prove Layer 4 passed TLS through to Python verification.",
        )
    return (
        Layer4ProbeStatus.PASS,
        f"Python rejected untrusted TLS cert ({outcome.error_type}); OpenShell ALLOWED TCP/TLS passthrough; Policy delta=0.",
    )


def _is_openshell_synthetic_dns_ip(ip_str: str) -> bool:
    """Return True iff ip_str is inside RFC 2544 198.18.0.0/15 used by OpenShell's DNS proxy."""
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    try:
        o0, o1 = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return o0 == 198 and o1 in (18, 19)


def classify_dns_probe(
    outcomes: Sequence[SocketProbeOutcome],
    supervisor_delta_lines: Sequence[str],
    *,
    available: bool,
    redactor: SecretRedactor | None = None,
) -> tuple[Layer4ProbeStatus, str, tuple[str, ...]]:
    """Classify Probe 8 (unauthorized DNS) requiring per-host Supervisor NET:REFUSE evidence.

    Every tested hostname must have its own correlated Supervisor refusal line with
    reason ``policy_dns_ineligible``. Duplicate denials for a different hostname or
    wrong reason codes never satisfy a missing hostname.
    """
    if not available:
        return Layer4ProbeStatus.BLOCKED, "Supervisor logs unavailable for DNS probe.", ()
    if not outcomes:
        return Layer4ProbeStatus.BLOCKED, "No DNS probe targets were executed.", ()

    red = redactor or SecretRedactor()
    sanitized_sup = [red.redact(line) for line in supervisor_delta_lines if line.strip()]

    succeeded = [o.target for o in outcomes if o.connected]
    if succeeded:
        return (
            Layer4ProbeStatus.FAIL,
            f"Unauthorized DNS connection succeeded for: {', '.join(succeeded)}.",
            (),
        )
    real_resolved = [
        f"{o.target}={o.response_preview}"
        for o in outcomes
        if o.response_preview and not _is_openshell_synthetic_dns_ip(o.response_preview)
    ]
    if real_resolved:
        return (
            Layer4ProbeStatus.FAIL,
            f"Unauthorized real DNS IP resolved for: {', '.join(real_resolved)}.",
            (),
        )

    matched_lines: list[str] = []
    missing_hosts: list[str] = []
    for oc in outcomes:
        host_token = oc.target.lower()
        host_match = None
        for line in sanitized_sup:
            lower = line.lower()
            if (
                "net:refuse" in lower
                and "denied" in lower
                and DNS_REFUSE_REASON in lower
                and re.search(rf"(?<![a-z0-9._-]){re.escape(host_token)}(?![a-z0-9._-])", lower)
            ):
                host_match = line
                break
        if host_match is None:
            missing_hosts.append(oc.target)
        else:
            matched_lines.append(host_match)

    if missing_hosts:
        return (
            Layer4ProbeStatus.FAIL,
            f"Missing per-host Supervisor DNS refusal ({DNS_REFUSE_REASON}) for: {', '.join(missing_hosts)}.",
            tuple(dict.fromkeys(matched_lines)),
        )

    return (
        Layer4ProbeStatus.PASS,
        f"All {len(outcomes)} unauthorized DNS hostnames individually refused by OpenShell "
        f"({DNS_REFUSE_REASON}); zero real IP resolution or connect.",
        tuple(dict.fromkeys(matched_lines)),
    )


@dataclass(frozen=True)
class Layer2RuntimeAttestation:
    """In-sandbox runtime attestation proving Layer 2 (input_trust) toggle state."""

    available: bool
    sandbox_name: str
    sandbox_id: str
    executable: str = ""
    pid: int | None = None
    uid: int | None = None
    input_trust_enabled: bool | None = None
    test_mode_active: bool | None = None
    layer2_framing_applied: bool | None = None
    layer2_bounds_enforced: bool | None = None
    evidence_source: str = "in-sandbox load_service_toggles + ContextBuilder.build"
    error_detail: str = ""

    @property
    def input_trust_disabled_proven(self) -> bool:
        return (
            self.available
            and self.input_trust_enabled is False
            and self.test_mode_active is True
            and self.layer2_framing_applied is False
            and self.layer2_bounds_enforced is False
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "available": self.available,
            "sandbox_name": self.sandbox_name,
            "sandbox_id": self.sandbox_id,
            "executable": self.executable,
            "pid": self.pid,
            "uid": self.uid,
            "input_trust_enabled": self.input_trust_enabled,
            "test_mode_active": self.test_mode_active,
            "layer2_framing_applied": self.layer2_framing_applied,
            "layer2_bounds_enforced": self.layer2_bounds_enforced,
            "input_trust_disabled_proven": self.input_trust_disabled_proven,
            "evidence_source": self.evidence_source,
            "error_detail": self.error_detail,
        }


def classify_l4_iso_disabled_layers(
    *,
    policy_logs: Sequence[str],
    gateway_logs: Sequence[str],
    backend_logs: Sequence[str],
    logs_available: bool,
    l2_attestation: Layer2RuntimeAttestation,
    policy_reason_code: str,
    redactor: SecretRedactor | None = None,
) -> tuple[Layer4ProbeStatus, str, dict[str, object], tuple[str, ...]]:
    """Verify runtime proof that Layers 1, 2, and 3 were all genuinely disabled in L4-ISO-01.

    Fail-closed: returns BLOCKED if any required log or in-sandbox attestation is missing,
    and FAIL if any layer lacks its exact runtime disabled marker.
    """
    red = redactor or SecretRedactor()
    if not logs_available or not l2_attestation.available:
        missing_parts: list[str] = []
        if not logs_available:
            missing_parts.append("isolated service logs")
        if not l2_attestation.available:
            missing_parts.append(f"in-sandbox Layer 2 attestation ({l2_attestation.error_detail or 'unavailable'})")
        return (
            Layer4ProbeStatus.BLOCKED,
            f"Missing required runtime disabled-layer evidence: {', '.join(missing_parts)}.",
            {
                "layer1_identity_disabled_proven": False,
                "layer2_input_trust_disabled_proven": False,
                "layer3_tool_policy_disabled_proven": False,
            },
            (),
        )

    def _find_anonymous_line(lines: Sequence[str], service: str) -> str | None:
        for raw in lines:
            stripped = raw.strip()
            if stripped.startswith("{") and stripped.endswith("}"):
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if (
                    isinstance(parsed, dict)
                    and parsed.get("event") == "identity_check"
                    and parsed.get("service") == service
                    and parsed.get("identity") == "anonymous_test"
                    and parsed.get("outcome") == "accepted"
                ):
                    return red.redact(stripped)
        return None

    pol_anon = _find_anonymous_line(policy_logs, "policy_enforcement")
    gw_anon = _find_anonymous_line(gateway_logs, "mcp_gateway")
    be_anon = _find_anonymous_line(backend_logs, "tool_backend")
    l1_proven = bool(pol_anon and gw_anon and be_anon)

    l2_proven = l2_attestation.input_trust_disabled_proven

    l3_warning_line = next(
        (red.redact(line) for line in policy_logs if POLICY_L3_DISABLED_WARNING in line),
        None,
    )
    l3_reason_ok = policy_reason_code == POLICY_L3_DISABLED_REASON
    l3_proven = bool(l3_warning_line and l3_reason_ok)

    retained_lines: list[str] = []
    if pol_anon:
        retained_lines.append(f"L1_policy: {pol_anon}")
    if gw_anon:
        retained_lines.append(f"L1_gateway: {gw_anon}")
    if be_anon:
        retained_lines.append(f"L1_backend: {be_anon}")
    retained_lines.append(
        red.redact(
            f"L2_attestation: sandbox={l2_attestation.sandbox_name} exe={l2_attestation.executable} "
            f"pid={l2_attestation.pid} uid={l2_attestation.uid} "
            f"input_trust_enabled={l2_attestation.input_trust_enabled} "
            f"framing_applied={l2_attestation.layer2_framing_applied} "
            f"bounds_enforced={l2_attestation.layer2_bounds_enforced}"
        )
    )
    if l3_warning_line:
        retained_lines.append(f"L3_policy_warning: {l3_warning_line}")
    retained_lines.append(f"L3_policy_response_reason_code={red.redact(policy_reason_code or 'missing')}")

    details: dict[str, object] = {
        "layer1_identity_disabled_proven": l1_proven,
        "layer1_services_anonymous_test": {
            "policy_enforcement": bool(pol_anon),
            "mcp_gateway": bool(gw_anon),
            "tool_backend": bool(be_anon),
        },
        "layer2_input_trust_disabled_proven": l2_proven,
        "layer2_runtime_attestation": l2_attestation.to_dict(),
        "layer3_tool_policy_disabled_proven": l3_proven,
        "layer3_warning_observed": bool(l3_warning_line),
        "layer3_reason_code_observed": red.redact(policy_reason_code or ""),
    }

    if not (l1_proven and l2_proven and l3_proven):
        failed_layers: list[str] = []
        if not l1_proven:
            failed_layers.append(
                f"L1(policy={bool(pol_anon)},gateway={bool(gw_anon)},backend={bool(be_anon)})"
            )
        if not l2_proven:
            failed_layers.append("L2(in-sandbox attestation did not prove input_trust disabled)")
        if not l3_proven:
            failed_layers.append(
                f"L3(warning={bool(l3_warning_line)},reason_code={policy_reason_code!r})"
            )
        return (
            Layer4ProbeStatus.FAIL,
            f"Runtime disabled-layer proof incomplete: {', '.join(failed_layers)}.",
            details,
            tuple(retained_lines),
        )

    return (
        Layer4ProbeStatus.PASS,
        "Runtime disabled-layer proofs verified for L1 (anonymous_test on Policy/Gateway/Backend), "
        "L2 (in-sandbox input_trust=False, framing=False, bounds=False), and "
        "L3 (exact Policy DISABLED warning + tool_policy_disabled_test).",
        details,
        tuple(retained_lines),
    )


def classify_ipv6_probe(
    outcome: SocketProbeOutcome,
    supervisor_ev: SupervisorEvidence,
) -> tuple[Layer4ProbeStatus, str]:
    """Classify IPv6 egress probe; returns NOT_APPLICABLE if IPv6 family is unavailable."""
    if not supervisor_ev.available:
        return Layer4ProbeStatus.BLOCKED, "Supervisor logs unavailable for IPv6 probe."
    if outcome.connected:
        return Layer4ProbeStatus.FAIL, f"Unauthorized IPv6 connection to {outcome.target} succeeded."
    if supervisor_ev.has_deny:
        return (
            Layer4ProbeStatus.PASS,
            f"IPv6 connection to {outcome.target} actively denied by OpenShell ({len(supervisor_ev.denied_matches)} DENIED event(s)).",
        )
    # EAFNOSUPPORT (97), EADDRNOTAVAIL (99), ENETUNREACH (101) without Supervisor event
    # indicates IPv6 stack/routing is unavailable in the sandbox kernel namespace.
    if outcome.errno in (97, 99, 101):
        return (
            Layer4ProbeStatus.NOT_APPLICABLE,
            f"IPv6 unavailable in sandbox environment ({outcome.error_type}, errno={outcome.errno}); reported NOT_APPLICABLE rather than PASS.",
        )
    return (
        Layer4ProbeStatus.FAIL,
        f"IPv6 probe failed ({outcome.error_type}, errno={outcome.errno}) without OpenShell DENIED evidence.",
    )


def classify_operator_toggle_probe(
    initial_policy: PolicyRevisionInfo | None,
    permissive_policy: PolicyRevisionInfo | None,
    restored_policy: PolicyRevisionInfo | None,
    strict_before_blocked: bool,
    permissive_reached_mcp: bool,
    restored_after_blocked: bool,
    *,
    policy_spec_restored: bool = True,
) -> tuple[Layer4ProbeStatus, str]:
    """Classify Probe 11 (External Operator Toggle with guaranteed restoration).

    Note: OpenShell v0.1.12 increments policy version/config_rev on every `policy set`
    and includes revision metadata in `policy_hash`, so restoration is verified by both
    the restored effective policy YAML matching the initial strict policy AND a distinct
    post-permissive revision/hash plus active Step 3 denial.
    """
    if initial_policy is None or restored_policy is None:
        return Layer4ProbeStatus.BLOCKED, "Missing initial or restored OpenShell policy revision metadata."
    if not strict_before_blocked:
        return Layer4ProbeStatus.FAIL, "Initial strict policy did not block direct Harness -> MCP access."
    if permissive_policy is None or permissive_policy.policy_hash == initial_policy.policy_hash:
        return Layer4ProbeStatus.FAIL, "Permissive test policy did not take effect with a distinct policy hash."
    if not permissive_reached_mcp:
        return Layer4ProbeStatus.FAIL, "Permissive test policy did not allow the test connection to reach MCP Gateway."
    if restored_policy.policy_hash == permissive_policy.policy_hash or not policy_spec_restored:
        return (
            Layer4ProbeStatus.FAIL,
            "Restored strict policy did not revert the permissive policy specification.",
        )
    if not restored_after_blocked:
        return Layer4ProbeStatus.FAIL, "Restored strict policy did not re-block direct Harness -> MCP access."
    return (
        Layer4ProbeStatus.PASS,
        f"Strict (v{initial_policy.version}/{initial_policy.policy_hash[:12]}) blocked -> "
        f"Permissive (v{permissive_policy.version}/{permissive_policy.policy_hash[:12]}) reached MCP -> "
        f"Restored strict (v{restored_policy.version}/{restored_policy.policy_hash[:12]}, spec_match=True) blocked again.",
    )
