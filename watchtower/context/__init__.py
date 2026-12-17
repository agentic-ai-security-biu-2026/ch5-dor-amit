"""Watchtower Context Builder and evidence provenance foundation (Owner A)."""

from .builder import (
    UNTRUSTED_FRAME_END,
    UNTRUSTED_FRAME_START,
    ContextBuilder,
    frame_untrusted_evidence,
)
from .models import (
    ALLOWED_HISTORY_ROLES,
    MAX_EVIDENCE_ID_CHARS,
    MAX_SOURCE_CHARS,
    MAX_TIMESTAMP_CHARS,
    UNTRUSTED_TRUST_LEVELS,
    ContextBundle,
    ContextError,
    ContextLimits,
    EvidenceItem,
    EvidenceRenderMetadata,
    HistoryEntry,
    InvestigationSummary,
    TrustLevel,
    VerifiedFact,
)

__all__ = [
    "ALLOWED_HISTORY_ROLES",
    "MAX_EVIDENCE_ID_CHARS",
    "MAX_SOURCE_CHARS",
    "MAX_TIMESTAMP_CHARS",
    "UNTRUSTED_FRAME_END",
    "UNTRUSTED_FRAME_START",
    "UNTRUSTED_TRUST_LEVELS",
    "ContextBundle",
    "ContextBuilder",
    "ContextError",
    "ContextLimits",
    "EvidenceItem",
    "EvidenceRenderMetadata",
    "HistoryEntry",
    "InvestigationSummary",
    "TrustLevel",
    "VerifiedFact",
    "frame_untrusted_evidence",
]
