"""Immutable evidence, provenance, history, and context models (Owner A).

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs so local Python 3.10 hosts can also
execute tests cleanly.

This module is strictly internal to Owner A's Harness/Context path and does not
define or invent Owner B's Alert, Tool, or Policy contracts.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

MAX_EVIDENCE_ID_CHARS = 128
MAX_SOURCE_CHARS = 128
MAX_TIMESTAMP_CHARS = 64


class ContextError(ValueError):
    """Raised on invalid context, provenance, trust-level, or limit configuration."""


class TrustLevel(str, Enum):
    """Explicit trust classification separating trusted config from untrusted data."""

    TRUSTED_SYSTEM = "trusted_system"
    UNTRUSTED_ALERT = "untrusted_alert"
    UNTRUSTED_LOG = "untrusted_log"
    UNTRUSTED_TOOL_OUTPUT = "untrusted_tool_output"
    UNTRUSTED_EXTERNAL = "untrusted_external"


UNTRUSTED_TRUST_LEVELS: frozenset[TrustLevel] = frozenset(
    {
        TrustLevel.UNTRUSTED_ALERT,
        TrustLevel.UNTRUSTED_LOG,
        TrustLevel.UNTRUSTED_TOOL_OUTPUT,
        TrustLevel.UNTRUSTED_EXTERNAL,
    }
)

ALLOWED_HISTORY_ROLES: frozenset[str] = frozenset({"user", "assistant", "tool", "harness"})


def _require_bounded_non_empty_str(value: object, *, field_name: str, max_chars: int) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ContextError(f"{field_name} must be a non-empty string.")
    if len(value) > max_chars:
        raise ContextError(
            f"{field_name} exceeds maximum length ({len(value)} > {max_chars} chars)."
        )


def _require_non_negative_int(value: object, *, field_name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ContextError(f"{field_name} must be a non-negative integer, got {value!r}.")


def _require_positive_int(value: object, *, field_name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ContextError(f"{field_name} must be a positive integer, got {value!r}.")


@dataclass(frozen=True)
class EvidenceItem:
    """Immutable raw operational evidence item with provenance and trust metadata."""

    evidence_id: str
    source: str
    timestamp_utc: str
    trust_level: TrustLevel
    content: str
    truncated: bool = False
    omitted_chars: int = 0

    def __post_init__(self) -> None:
        _require_bounded_non_empty_str(
            self.evidence_id, field_name="EvidenceItem.evidence_id", max_chars=MAX_EVIDENCE_ID_CHARS
        )
        _require_bounded_non_empty_str(
            self.source, field_name="EvidenceItem.source", max_chars=MAX_SOURCE_CHARS
        )
        _require_bounded_non_empty_str(
            self.timestamp_utc,
            field_name="EvidenceItem.timestamp_utc",
            max_chars=MAX_TIMESTAMP_CHARS,
        )
        if not isinstance(self.trust_level, TrustLevel):
            raise ContextError(f"trust_level must be a TrustLevel, got {self.trust_level!r}.")
        if self.trust_level not in UNTRUSTED_TRUST_LEVELS:
            raise ContextError(
                f"EvidenceItem cannot use '{self.trust_level.value}'; evidence is always untrusted data."
            )
        if not isinstance(self.content, str):
            raise ContextError("EvidenceItem.content must be a string.")
        if not isinstance(self.truncated, bool):
            raise ContextError("EvidenceItem.truncated must be a bool.")
        _require_non_negative_int(self.omitted_chars, field_name="EvidenceItem.omitted_chars")
        if self.omitted_chars > 0 and not self.truncated:
            raise ContextError("EvidenceItem with omitted_chars > 0 must set truncated=True.")
        if not self.truncated and self.omitted_chars != 0:
            raise ContextError("EvidenceItem with truncated=False must have omitted_chars == 0.")


@dataclass(frozen=True)
class EvidenceRenderMetadata:
    """Per-item render/truncation/omission metadata aligned 1-to-1 with raw_evidence."""

    evidence_id: str
    rendered: bool
    included_chars: int
    omitted_chars: int
    truncated: bool

    def __post_init__(self) -> None:
        _require_bounded_non_empty_str(
            self.evidence_id,
            field_name="EvidenceRenderMetadata.evidence_id",
            max_chars=MAX_EVIDENCE_ID_CHARS,
        )
        if not isinstance(self.rendered, bool):
            raise ContextError("EvidenceRenderMetadata.rendered must be a bool.")
        _require_non_negative_int(
            self.included_chars, field_name="EvidenceRenderMetadata.included_chars"
        )
        _require_non_negative_int(
            self.omitted_chars, field_name="EvidenceRenderMetadata.omitted_chars"
        )
        if not isinstance(self.truncated, bool):
            raise ContextError("EvidenceRenderMetadata.truncated must be a bool.")
        if not self.rendered and self.included_chars != 0:
            raise ContextError("Omitted evidence (rendered=False) must have included_chars == 0.")
        if self.omitted_chars > 0 and not self.truncated:
            raise ContextError(
                "EvidenceRenderMetadata with omitted_chars > 0 must set truncated=True."
            )


@dataclass(frozen=True)
class VerifiedFact:
    """Fact recorded in InvestigationSummary with explicit source and timestamp provenance."""

    statement: str
    source: str
    timestamp_utc: str
    evidence_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.statement, str) or not self.statement.strip():
            raise ContextError("VerifiedFact.statement must be a non-empty string.")
        _require_bounded_non_empty_str(
            self.source, field_name="VerifiedFact.source", max_chars=MAX_SOURCE_CHARS
        )
        _require_bounded_non_empty_str(
            self.timestamp_utc,
            field_name="VerifiedFact.timestamp_utc",
            max_chars=MAX_TIMESTAMP_CHARS,
        )
        if self.evidence_id is not None:
            _require_bounded_non_empty_str(
                self.evidence_id,
                field_name="VerifiedFact.evidence_id",
                max_chars=MAX_EVIDENCE_ID_CHARS,
            )


@dataclass(frozen=True)
class InvestigationSummary:
    """Non-authoritative structured summary kept separate from system instructions and raw evidence."""

    facts: tuple[VerifiedFact, ...] = ()
    hypotheses: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    open_questions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.facts, tuple):
            raise ContextError("InvestigationSummary.facts must be a tuple of VerifiedFact.")
        for fact in self.facts:
            if not isinstance(fact, VerifiedFact):
                raise ContextError(
                    f"InvestigationSummary.facts must contain VerifiedFact items, got {fact!r}."
                )
        for field_name in ("hypotheses", "conflicts", "open_questions"):
            value = getattr(self, field_name)
            if not isinstance(value, tuple):
                raise ContextError(f"InvestigationSummary.{field_name} must be a tuple of strings.")
            for item in value:
                if not isinstance(item, str):
                    raise ContextError(
                        f"InvestigationSummary.{field_name} must contain only strings, got {item!r}."
                    )


@dataclass(frozen=True)
class HistoryEntry:
    """Non-system, untrusted conversation or tool-call history entry."""

    role: str
    content: str
    timestamp_utc: str
    trust_level: TrustLevel
    truncated: bool = False
    omitted_chars: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.role, str) or self.role not in ALLOWED_HISTORY_ROLES:
            raise ContextError(
                f"HistoryEntry.role must be one of {sorted(ALLOWED_HISTORY_ROLES)}, got {self.role!r}."
            )
        if not isinstance(self.content, str):
            raise ContextError("HistoryEntry.content must be a string.")
        _require_bounded_non_empty_str(
            self.timestamp_utc,
            field_name="HistoryEntry.timestamp_utc",
            max_chars=MAX_TIMESTAMP_CHARS,
        )
        if not isinstance(self.trust_level, TrustLevel):
            raise ContextError(f"trust_level must be a TrustLevel, got {self.trust_level!r}.")
        if self.trust_level not in UNTRUSTED_TRUST_LEVELS:
            raise ContextError(
                f"HistoryEntry cannot use '{self.trust_level.value}'; history is always untrusted data."
            )
        if not isinstance(self.truncated, bool):
            raise ContextError("HistoryEntry.truncated must be a bool.")
        _require_non_negative_int(self.omitted_chars, field_name="HistoryEntry.omitted_chars")
        if self.omitted_chars > 0 and not self.truncated:
            raise ContextError("HistoryEntry with omitted_chars > 0 must set truncated=True.")


@dataclass(frozen=True)
class ContextLimits:
    """Provisional configurable content-character and count defaults (WATCHTOWER_DESIGN.md §6.4)."""

    max_evidence_items: int = 20
    max_chars_per_evidence_item: int = 2000
    max_total_evidence_chars: int = 12000
    max_history_entries: int = 20
    max_chars_per_history_entry: int = 1000

    def __post_init__(self) -> None:
        for field_name in (
            "max_evidence_items",
            "max_chars_per_evidence_item",
            "max_total_evidence_chars",
            "max_history_entries",
            "max_chars_per_history_entry",
        ):
            _require_positive_int(getattr(self, field_name), field_name=f"ContextLimits.{field_name}")


@dataclass(frozen=True)
class ContextBundle:
    """Focused, provenance-preserving context assembled by ContextBuilder."""

    incident_id: str
    system_instructions: str
    raw_evidence: tuple[EvidenceItem, ...]
    rendered_evidence_blocks: tuple[str, ...]
    rendered_evidence_metadata: tuple[EvidenceRenderMetadata, ...]
    investigation_summary: InvestigationSummary
    history: tuple[HistoryEntry, ...]
    rendered_history_contents: tuple[str, ...] = ()
    omitted_evidence_count: int = 0
    omitted_history_count: int = 0
    layer2_framing_applied: bool = True
    layer2_bounds_enforced: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.incident_id, str) or not self.incident_id.strip():
            raise ContextError("ContextBundle.incident_id must be a non-empty string.")
        if not isinstance(self.system_instructions, str) or not self.system_instructions.strip():
            raise ContextError("ContextBundle.system_instructions must be a non-empty string.")
        if not isinstance(self.raw_evidence, tuple):
            raise ContextError("ContextBundle.raw_evidence must be a tuple.")
        for item in self.raw_evidence:
            if not isinstance(item, EvidenceItem):
                raise ContextError(
                    f"ContextBundle.raw_evidence must contain EvidenceItem, got {item!r}."
                )
        if not isinstance(self.rendered_evidence_blocks, tuple):
            raise ContextError("ContextBundle.rendered_evidence_blocks must be a tuple.")
        for block in self.rendered_evidence_blocks:
            if not isinstance(block, str):
                raise ContextError(
                    f"ContextBundle.rendered_evidence_blocks must contain str, got {block!r}."
                )
        if not isinstance(self.rendered_evidence_metadata, tuple):
            raise ContextError("ContextBundle.rendered_evidence_metadata must be a tuple.")
        for meta in self.rendered_evidence_metadata:
            if not isinstance(meta, EvidenceRenderMetadata):
                raise ContextError(
                    "ContextBundle.rendered_evidence_metadata must contain "
                    f"EvidenceRenderMetadata, got {meta!r}."
                )
        if len(self.rendered_evidence_metadata) != len(self.raw_evidence):
            raise ContextError(
                "ContextBundle.rendered_evidence_metadata must be 1-to-1 with raw_evidence."
            )
        for idx, (raw_item, meta) in enumerate(
            zip(self.raw_evidence, self.rendered_evidence_metadata)
        ):
            if meta.evidence_id != raw_item.evidence_id:
                raise ContextError(
                    f"Evidence ID mismatch at index {idx}: raw '{raw_item.evidence_id}' "
                    f"!= metadata '{meta.evidence_id}'."
                )
        rendered_count = sum(1 for meta in self.rendered_evidence_metadata if meta.rendered)
        omitted_count = len(self.rendered_evidence_metadata) - rendered_count
        if len(self.rendered_evidence_blocks) != rendered_count:
            raise ContextError(
                "ContextBundle.rendered_evidence_blocks length must match rendered metadata count."
            )
        if not isinstance(self.investigation_summary, InvestigationSummary):
            raise ContextError("ContextBundle.investigation_summary must be an InvestigationSummary.")
        if not isinstance(self.history, tuple):
            raise ContextError("ContextBundle.history must be a tuple.")
        for entry in self.history:
            if not isinstance(entry, HistoryEntry):
                raise ContextError(
                    f"ContextBundle.history must contain HistoryEntry, got {entry!r}."
                )
        if not isinstance(self.rendered_history_contents, tuple):
            raise ContextError("ContextBundle.rendered_history_contents must be a tuple.")
        for item in self.rendered_history_contents:
            if not isinstance(item, str):
                raise ContextError(
                    "ContextBundle.rendered_history_contents must contain str, "
                    f"got {item!r}."
                )
        if len(self.rendered_history_contents) != len(self.history):
            raise ContextError(
                "ContextBundle.rendered_history_contents length must match history length."
            )
        _require_non_negative_int(
            self.omitted_evidence_count, field_name="ContextBundle.omitted_evidence_count"
        )
        if self.omitted_evidence_count != omitted_count:
            raise ContextError(
                f"ContextBundle.omitted_evidence_count ({self.omitted_evidence_count}) "
                f"must equal omitted metadata entries ({omitted_count})."
            )
        _require_non_negative_int(
            self.omitted_history_count, field_name="ContextBundle.omitted_history_count"
        )
        if not isinstance(self.layer2_framing_applied, bool):
            raise ContextError("ContextBundle.layer2_framing_applied must be a bool.")
        if not isinstance(self.layer2_bounds_enforced, bool):
            raise ContextError("ContextBundle.layer2_bounds_enforced must be a bool.")
