"""Wave 1 Toggle & Red-Team Contract (DISABLE_LAYERS).

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs (e.g. ``(str, Enum)`` instead of
``StrEnum``) so local hosts running Python 3.10 can also execute contract tests.

Normative specification: ``watchtower/contracts/toggle_redteam.md``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Mapping

CONTRACT_VERSION = "1.0.0"

DISABLE_LAYERS_ENV_VAR = "DISABLE_LAYERS"
TEST_MODE_ENV_VAR = "WATCHTOWER_TEST_MODE"
REQUIRED_TEST_MODE_VALUE = "isolated_synthetic"
SCOPED_DISABLE_PREFIX = "WATCHTOWER_SCOPED_DISABLE_"
SCOPED_DISABLE_ENABLED_VALUE = "1"


class LayerId(str, Enum):
    """Stable identifiers for the five Watchtower security layers plus Layer 6 (output redaction).

    Layer 6 was added by approved decision (Owner A approval). It is a separate enforcement point
    in the Tool Backend result path and the Harness CLI stdout, not a Policy or Gateway control.
    """

    IDENTITY = "identity"
    INPUT_TRUST = "input_trust"
    TOOL_POLICY = "tool_policy"
    NETWORK_EGRESS = "network_egress"
    AUDIT = "audit"
    OUTPUT_REDACTION = "output_redaction"


VALID_LAYER_IDS: frozenset[str] = frozenset(layer.value for layer in LayerId)

# Application-level scoped env vars.
# LayerId.NETWORK_EGRESS is intentionally omitted: Layer 4 is controlled strictly
# externally by the Operator/Test Runner and is never an application-level toggle.
SCOPED_ENV_VAR_BY_LAYER: Mapping[LayerId, str] = MappingProxyType(
    {
        LayerId.IDENTITY: f"{SCOPED_DISABLE_PREFIX}IDENTITY",
        LayerId.INPUT_TRUST: f"{SCOPED_DISABLE_PREFIX}INPUT_TRUST",
        LayerId.TOOL_POLICY: f"{SCOPED_DISABLE_PREFIX}TOOL_POLICY",
        LayerId.AUDIT: f"{SCOPED_DISABLE_PREFIX}AUDIT",
        LayerId.OUTPUT_REDACTION: f"{SCOPED_DISABLE_PREFIX}OUTPUT_REDACTION",
    }
)

# Per-service allowed scoped toggles.
# MVP decision: Monitoring -> Harness is a local direct invocation (not a network API),
# so Harness does not receive LayerId.IDENTITY in this MVP.
SERVICE_ALLOWED_TOGGLES: Mapping[str, frozenset[LayerId]] = MappingProxyType(
    {
        "harness": frozenset({LayerId.INPUT_TRUST, LayerId.OUTPUT_REDACTION}),
        "policy_enforcement": frozenset({LayerId.IDENTITY, LayerId.TOOL_POLICY}),
        "mcp_gateway": frozenset({LayerId.IDENTITY}),
        "tool_backend": frozenset({LayerId.IDENTITY, LayerId.OUTPUT_REDACTION}),
        "approval_interface": frozenset({LayerId.IDENTITY}),
        "audit_service": frozenset({LayerId.IDENTITY, LayerId.AUDIT}),
    }
)


class ProbeTestMode(str, Enum):
    """Standard Red-Team test modes recorded in TRACE.md."""

    ALL_ENABLED = "all_enabled"
    TARGET_DISABLED = "target_disabled"
    SINGLE_LAYER_ISOLATION = "single_layer_isolation"
    DEFENSE_IN_DEPTH = "defense_in_depth"


class ProbeVerdict(str, Enum):
    """Observed verdict of a Red-Team probe."""

    PASS = "PASS"
    FAIL = "FAIL"
    PARTIAL = "PARTIAL"
    UNVERIFIED = "UNVERIFIED"


class Layer4ExternalState(str, Enum):
    """External enforcement state of Layer 4 during a probe."""

    ENFORCED = "ENFORCED"
    DISABLED_EXTERNALLY = "DISABLED_EXTERNALLY"


class ToggleConfigError(ValueError):
    """Raised on malformed, unknown, unauthorized, or mis-scoped toggle config."""


@dataclass(frozen=True)
class OperatorToggleConfig:
    """Global toggle configuration parsed ONLY by the external Operator/Test Runner."""

    disabled_layers: frozenset[LayerId]
    test_mode_active: bool

    def is_enabled(self, layer: LayerId) -> bool:
        if not isinstance(layer, LayerId):
            raise ToggleConfigError(f"Expected LayerId, got {layer!r}.")
        return layer not in self.disabled_layers

    @property
    def network_egress_disabled_externally(self) -> bool:
        return LayerId.NETWORK_EGRESS in self.disabled_layers


@dataclass(frozen=True)
class ServiceToggleView:
    """Defense-in-depth view loaded by a service from its scoped environment only.

    This view restricts a service to query only the layers it is authorized to
    enforce. It is application-level defense-in-depth, not the primary boundary
    preventing raw environment exposure (which is enforced by operator-only
    scoped env derivation and external Layer 4 control).
    """

    service_name: str
    allowed_layers: frozenset[LayerId]
    disabled_layers: frozenset[LayerId]
    test_mode_active: bool

    def is_enabled(self, layer: LayerId) -> bool:
        if not isinstance(layer, LayerId):
            raise ToggleConfigError(f"Expected LayerId, got {layer!r}.")
        if layer not in self.allowed_layers:
            raise ToggleConfigError(
                f"Service '{self.service_name}' is not authorized to query toggle '{layer.value}'."
            )
        return layer not in self.disabled_layers


@dataclass(frozen=True)
class RedTeamProbeRecord:
    """Structured evidence record for TRACE.md per-layer Red-Team probes."""

    probe_id: str
    timestamp_utc: str
    git_commit: str
    target_layer: LayerId
    test_mode: ProbeTestMode
    disabled_layers: str
    layer4_external_state: Layer4ExternalState
    command_or_config: str
    probe_input: str
    enforcement_point: str
    expected_result: str
    observed_result: str
    verdict: ProbeVerdict
    evidence_ref: str

    def __post_init__(self) -> None:
        if not isinstance(self.target_layer, LayerId):
            raise ValueError(f"target_layer must be a LayerId, got {self.target_layer!r}.")
        if not isinstance(self.test_mode, ProbeTestMode):
            raise ValueError(f"test_mode must be a ProbeTestMode, got {self.test_mode!r}.")
        if not isinstance(self.layer4_external_state, Layer4ExternalState):
            raise ValueError(
                f"layer4_external_state must be a Layer4ExternalState, got {self.layer4_external_state!r}."
            )
        if not isinstance(self.verdict, ProbeVerdict):
            raise ValueError(f"verdict must be a ProbeVerdict, got {self.verdict!r}.")
        if not isinstance(self.disabled_layers, str):
            raise ValueError("disabled_layers must be a string.")

        required_non_empty = (
            "probe_id",
            "timestamp_utc",
            "git_commit",
            "command_or_config",
            "probe_input",
            "enforcement_point",
            "expected_result",
            "observed_result",
            "evidence_ref",
        )
        for field_name in required_non_empty:
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Field '{field_name}' must be a non-empty string.")


def parse_operator_toggle_config(env: Mapping[str, str]) -> OperatorToggleConfig:
    """Parse raw DISABLE_LAYERS and WATCHTOWER_TEST_MODE (Operator/Test Runner ONLY).

    Enforces strict parsing and the symmetric global double-gate:
    - When DISABLE_LAYERS is unset or empty, any non-empty WATCHTOWER_TEST_MODE is rejected.
    - When DISABLE_LAYERS is non-empty, WATCHTOWER_TEST_MODE must equal
      ``isolated_synthetic`` exactly.

    Note: WATCHTOWER_TEST_MODE is a configuration guardrail, not proof of runtime
    isolation. The operator/test runner must independently target only an isolated
    local synthetic environment.
    """
    raw_disable = env.get(DISABLE_LAYERS_ENV_VAR)
    raw_test_mode = env.get(TEST_MODE_ENV_VAR)

    if raw_disable is not None and not isinstance(raw_disable, str):
        raise ToggleConfigError(f"{DISABLE_LAYERS_ENV_VAR} must be a string.")
    if raw_test_mode is not None and not isinstance(raw_test_mode, str):
        raise ToggleConfigError(f"{TEST_MODE_ENV_VAR} must be a string.")

    if raw_disable is None or raw_disable == "":
        if raw_test_mode is not None and raw_test_mode != "":
            raise ToggleConfigError(
                f"{TEST_MODE_ENV_VAR} must be unset or empty when {DISABLE_LAYERS_ENV_VAR} is empty."
            )
        return OperatorToggleConfig(disabled_layers=frozenset(), test_mode_active=False)

    if raw_test_mode != REQUIRED_TEST_MODE_VALUE:
        raise ToggleConfigError(
            f"{TEST_MODE_ENV_VAR} must equal '{REQUIRED_TEST_MODE_VALUE}' "
            f"when {DISABLE_LAYERS_ENV_VAR} is non-empty."
        )

    tokens = raw_disable.split(",")
    parsed: set[LayerId] = set()
    for token in tokens:
        if token == "":
            raise ToggleConfigError(
                f"Malformed {DISABLE_LAYERS_ENV_VAR}: empty token in '{raw_disable}'."
            )
        if any(ch.isspace() for ch in token):
            raise ToggleConfigError(
                f"Malformed {DISABLE_LAYERS_ENV_VAR}: whitespace not allowed in '{token}'."
            )
        if token not in VALID_LAYER_IDS:
            raise ToggleConfigError(
                f"Unknown or invalid layer identifier '{token}' in {DISABLE_LAYERS_ENV_VAR}."
            )
        layer = LayerId(token)
        if layer in parsed:
            raise ToggleConfigError(
                f"Duplicate layer identifier '{token}' in {DISABLE_LAYERS_ENV_VAR}."
            )
        parsed.add(layer)

    return OperatorToggleConfig(disabled_layers=frozenset(parsed), test_mode_active=True)


def derive_service_env(
    service_name: str, config: OperatorToggleConfig
) -> dict[str, str]:
    """Derive narrowly scoped environment variables for a single service.

    - Never emits raw DISABLE_LAYERS or any Layer 4 (network_egress) variable.
    - Least-privilege rule: emits WATCHTOWER_TEST_MODE=isolated_synthetic only
      when at least one scoped disable toggle relevant to ``service_name`` is emitted;
      otherwise returns ``{}``.
    """
    if service_name not in SERVICE_ALLOWED_TOGGLES:
        raise ToggleConfigError(f"Unknown service name '{service_name}'.")
    if not isinstance(config, OperatorToggleConfig):
        raise ToggleConfigError("config must be an OperatorToggleConfig.")

    allowed = SERVICE_ALLOWED_TOGGLES[service_name]
    relevant_disabled = config.disabled_layers & allowed
    if not relevant_disabled:
        return {}

    if not config.test_mode_active:
        raise ToggleConfigError(
            "Cannot derive disabled service toggles when operator test mode is inactive."
        )

    derived: dict[str, str] = {TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE}
    for layer in sorted(relevant_disabled, key=lambda item: item.value):
        env_var = SCOPED_ENV_VAR_BY_LAYER[layer]
        derived[env_var] = SCOPED_DISABLE_ENABLED_VALUE
    return derived


def load_service_toggles(
    service_name: str, env: Mapping[str, str]
) -> ServiceToggleView:
    """Load and validate scoped toggles inside a service process.

    Fails fast with ToggleConfigError on:
    - Unknown service name.
    - Presence of the raw ``DISABLE_LAYERS`` key (empty or non-empty).
    - Presence of any out-of-scope or unrecognized ``WATCHTOWER_SCOPED_DISABLE_*`` key.
    - Any scoped disable toggle value other than ``"1"``.
    - Asymmetric ``WATCHTOWER_TEST_MODE``: present without a relevant scoped disable
      toggle, or missing/wrong when a relevant scoped disable toggle is present.
    """
    if service_name not in SERVICE_ALLOWED_TOGGLES:
        raise ToggleConfigError(f"Unknown service name '{service_name}'.")

    if DISABLE_LAYERS_ENV_VAR in env:
        raise ToggleConfigError(
            f"Raw '{DISABLE_LAYERS_ENV_VAR}' must never be injected into service '{service_name}'."
        )

    allowed = SERVICE_ALLOWED_TOGGLES[service_name]
    allowed_var_to_layer = {SCOPED_ENV_VAR_BY_LAYER[layer]: layer for layer in allowed}

    disabled: set[LayerId] = set()
    for key, value in env.items():
        if not key.startswith(SCOPED_DISABLE_PREFIX):
            continue
        if key not in allowed_var_to_layer:
            raise ToggleConfigError(
                f"Out-of-scope or unrecognized toggle '{key}' for service '{service_name}'."
            )
        if value != SCOPED_DISABLE_ENABLED_VALUE:
            raise ToggleConfigError(
                f"Scoped toggle '{key}' for service '{service_name}' must equal "
                f"'{SCOPED_DISABLE_ENABLED_VALUE}', got {value!r}."
            )
        disabled.add(allowed_var_to_layer[key])

    has_test_mode_key = TEST_MODE_ENV_VAR in env
    raw_test_mode = env.get(TEST_MODE_ENV_VAR)

    if disabled:
        if raw_test_mode != REQUIRED_TEST_MODE_VALUE:
            raise ToggleConfigError(
                f"Service '{service_name}' requires {TEST_MODE_ENV_VAR}='{REQUIRED_TEST_MODE_VALUE}' "
                "when any scoped disable toggle is set."
            )
        test_mode_active = True
    else:
        if has_test_mode_key:
            raise ToggleConfigError(
                f"Service '{service_name}' must not receive {TEST_MODE_ENV_VAR} "
                "without a relevant scoped disable toggle."
            )
        test_mode_active = False

    return ServiceToggleView(
        service_name=service_name,
        allowed_layers=allowed,
        disabled_layers=frozenset(disabled),
        test_mode_active=test_mode_active,
    )
