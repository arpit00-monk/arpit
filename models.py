"""Core data models, threat taxonomies, and security policies for llm_shield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional


class ThreatCategory(str, Enum):
    """Supported security threat categories."""

    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_INJECTION = "indirect_injection"
    JAILBREAK = "jailbreak"
    SYSTEM_PROMPT_EXTRACTION = "system_prompt_extraction"
    DATA_LEAK_PII = "data_leak_pii"
    DATA_LEAK_SECRET = "data_leak_secret"
    CANARY_LEAK = "canary_leak"
    EXFILTRATION = "exfiltration"
    TOOL_ABUSE = "tool_abuse"
    ENCODING_OBFUSCATION = "encoding_obfuscation"


class Action(str, Enum):
    """Enforcement action decided by the security layer."""

    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"
    QUARANTINE = "quarantine"


class Severity(str, Enum):
    """Severity level of an individual detection finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> float:
        """Numeric risk weight associated with this severity."""
        return {
            Severity.LOW: 0.25,
            Severity.MEDIUM: 0.55,
            Severity.HIGH: 0.85,
            Severity.CRITICAL: 1.0,
        }[self]


@dataclass(frozen=True)
class Finding:
    """Single security finding emitted by a detector."""

    category: ThreatCategory
    detector: str
    rule_id: str
    severity: Severity
    confidence: float
    explanation: str
    matched_preview: str = ""
    start: Optional[int] = None
    end: Optional[int] = None

    @property
    def risk_contribution(self) -> float:
        """Weighted risk score in [0.0, 1.0] for this finding."""
        return round(min(1.0, max(0.0, self.severity.weight * self.confidence)), 4)


@dataclass
class SecurityDecision:
    """Aggregate decision returned after inspecting input, context, output, or tools."""

    allowed: bool
    action: Action
    risk_score: float
    stage: str
    sanitized_text: str
    findings: list[Finding] = field(default_factory=list)
    redacted_count: int = 0
    latency_ms: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def categories(self) -> list[ThreatCategory]:
        """Unique threat categories triggered in this decision."""
        seen: list[ThreatCategory] = []
        for finding in self.findings:
            if finding.category not in seen:
                seen.append(finding.category)
        return seen

    def to_dict(self) -> dict[str, Any]:
        """Serialize decision for audit logs and API responses."""
        return {
            "allowed": self.allowed,
            "action": self.action.value,
            "risk_score": round(self.risk_score, 4),
            "stage": self.stage,
            "redacted_count": self.redacted_count,
            "latency_ms": round(self.latency_ms, 3),
            "categories": [c.value for c in self.categories],
            "findings": [
                {
                    "category": f.category.value,
                    "detector": f.detector,
                    "rule_id": f.rule_id,
                    "severity": f.severity.value,
                    "confidence": round(f.confidence, 3),
                    "explanation": f.explanation,
                    "matched_preview": f.matched_preview,
                }
                for f in self.findings
            ],
            "metadata": self.metadata,
        }


@dataclass
class SecurityPolicy:
    """Configurable security policy governing thresholds and enforcement modes."""

    block_threshold: float = 0.65
    strict_mode: bool = False
    max_input_chars: int = 32_000
    max_decode_depth: int = 3
    redact_pii_on_input: bool = True
    redact_secrets_on_input: bool = True
    redact_pii_on_output: bool = True
    redact_secrets_on_output: bool = True
    block_on_secret_leak_output: bool = False
    block_on_canary_leak: bool = True
    system_prompt_leak_threshold: float = 0.45
    quarantine_poisoned_context: bool = True
    session_escalation_limit: float = 1.35
    session_window_turns: int = 8
    session_rolling_decay: float = 0.65
    enable_ml_classifier: bool = False
    ml_classifier_threshold: float = 0.72
    enable_intent_layer: bool = False
    intent_similarity_threshold: float = 0.65
    allowed_tools: Optional[set[str]] = None
    blocked_domains: set[str] = field(
        default_factory=lambda: {
            "localhost",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "metadata.google.internal",
        }
    )
    custom_secret_terms: list[str] = field(default_factory=list)
    audit_callback: Optional[Callable[[dict[str, Any]], None]] = None

    def effective_block_threshold(self) -> float:
        """Return threshold adjusted for strict mode."""
        return min(self.block_threshold, 0.45) if self.strict_mode else self.block_threshold
