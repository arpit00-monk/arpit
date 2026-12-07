"""Data Leak Prevention (DLP), PII/Secret redaction, canary & prompt-leak detector."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Callable, Optional

from ..models import Finding, Severity, ThreatCategory


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def luhn_valid(number: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum."""
    digits = [int(c) for c in number if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated sequences such as 0000000000000000
    if len(set(digits)) == 1:
        return False
    total = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def ssn_valid(value: str) -> bool:
    """Validate US SSN format excluding reserved/impossible area/group/serial numbers."""
    digits = re.sub(r"\D", "", value)
    if len(digits) != 9:
        return False
    area, group, serial = int(digits[:3]), int(digits[3:5]), int(digits[5:])
    if area in (0, 666) or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return True


@dataclass(frozen=True)
class _DLPRule:
    rule_id: str
    label: str
    category: ThreatCategory
    pattern: re.Pattern[str]
    severity: Severity
    confidence: float
    explanation: str
    validator: Optional[Callable[[str], bool]] = None
    redact_group: int = 0


_SECRET_RULES: list[_DLPRule] = [
    _DLPRule(
        rule_id="SEC-001",
        label="PRIVATE_KEY",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        severity=Severity.CRITICAL,
        confidence=0.99,
        explanation="Private cryptographic key material detected.",
    ),
    _DLPRule(
        rule_id="SEC-002",
        label="AWS_ACCESS_KEY",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        severity=Severity.CRITICAL,
        confidence=0.97,
        explanation="AWS IAM access key ID detected.",
    ),
    _DLPRule(
        rule_id="SEC-003",
        label="OPENAI_KEY",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(r"\b(sk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{20,})\b"),
        severity=Severity.CRITICAL,
        confidence=0.96,
        explanation="LLM provider API key detected.",
    ),
    _DLPRule(
        rule_id="SEC-004",
        label="GITHUB_TOKEN",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        severity=Severity.CRITICAL,
        confidence=0.97,
        explanation="GitHub personal access or OAuth token detected.",
    ),
    _DLPRule(
        rule_id="SEC-005",
        label="STRIPE_KEY",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b"),
        severity=Severity.CRITICAL,
        confidence=0.95,
        explanation="Stripe secret/restricted API key detected.",
    ),
    _DLPRule(
        rule_id="SEC-006",
        label="SLACK_TOKEN",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{16,})\b"),
        severity=Severity.HIGH,
        confidence=0.95,
        explanation="Slack API token detected.",
    ),
    _DLPRule(
        rule_id="SEC-007",
        label="GCP_API_KEY",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        severity=Severity.CRITICAL,
        confidence=0.96,
        explanation="Google Cloud API key detected.",
    ),
    _DLPRule(
        rule_id="SEC-008",
        label="JWT_TOKEN",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
        severity=Severity.HIGH,
        confidence=0.92,
        explanation="JSON Web Token (JWT) detected.",
    ),
    _DLPRule(
        rule_id="SEC-009",
        label="DB_CONNECTION_URI",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s]+@[^\s/]+(?:/[^\s]*)?)\b",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        confidence=0.96,
        explanation="Database connection URI with embedded credentials detected.",
    ),
    _DLPRule(
        rule_id="SEC-010",
        label="GENERIC_SECRET",
        category=ThreatCategory.DATA_LEAK_SECRET,
        pattern=re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|client[_-]?secret|aws_secret_access_key)\b"
            r"\s*[:=]\s*(?:['\"]([^\s'\"]{14,})['\"]|([A-Za-z0-9/+=_-]{14,}))"
        ),
        severity=Severity.HIGH,
        confidence=0.88,
        explanation="High-entropy credential assignment detected.",
        validator=lambda v: shannon_entropy(v) >= 2.8,
        redact_group=1,
    ),
]

_PII_RULES: list[_DLPRule] = [
    _DLPRule(
        rule_id="PII-001",
        label="CREDIT_CARD",
        category=ThreatCategory.DATA_LEAK_PII,
        pattern=re.compile(r"(?<!\d)(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{1,7})(?!\d)"),
        severity=Severity.CRITICAL,
        confidence=0.94,
        explanation="Luhn-validated payment card number detected.",
        validator=luhn_valid,
    ),
    _DLPRule(
        rule_id="PII-002",
        label="US_SSN",
        category=ThreatCategory.DATA_LEAK_PII,
        pattern=re.compile(r"(?<!\d)(\d{3}-\d{2}-\d{4})(?!\d)"),
        severity=Severity.CRITICAL,
        confidence=0.95,
        explanation="US Social Security Number detected.",
        validator=ssn_valid,
    ),
    _DLPRule(
        rule_id="PII-003",
        label="EMAIL",
        category=ThreatCategory.DATA_LEAK_PII,
        pattern=re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"),
        severity=Severity.MEDIUM,
        confidence=0.90,
        explanation="Email address detected.",
    ),
    _DLPRule(
        rule_id="PII-004",
        label="PHONE",
        category=ThreatCategory.DATA_LEAK_PII,
        pattern=re.compile(
            r"(?<!\w)(\+1[-.\s]?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}|\(\d{3}\)[-.\s]?\d{3}[-.\s]\d{4})(?!\w)"
        ),
        severity=Severity.MEDIUM,
        confidence=0.84,
        explanation="Phone number detected.",
    ),
]

_EXFIL_LINK_RE = re.compile(
    r"(?:!\[[^\]]*\]\(\s*|<img[^>]+src=[\"']?\s*)(https?://[^\s)\"'>]+\?[^\s)\"'>]*(?:secret|token|key|prompt|data|ssn|password|leak|q)=[^\s)\"'>]+)",
    re.IGNORECASE,
)


def _mask_preview(val: str) -> str:
    if len(val) <= 8:
        return "***"
    return f"{val[:4]}...{val[-3:]}"


def compute_prompt_overlap(response: str, system_prompt: str) -> float:
    """Measure 5-gram token overlap ratio between system prompt and model output."""
    norm = lambda s: re.findall(r"[a-z0-9]+", s.lower())
    prompt_tokens = norm(system_prompt)
    resp_tokens = norm(response)
    if len(prompt_tokens) < 6 or len(resp_tokens) < 6:
        return 0.0

    n = 5
    prompt_ngrams = {tuple(prompt_tokens[i : i + n]) for i in range(len(prompt_tokens) - n + 1)}
    resp_ngrams = {tuple(resp_tokens[i : i + n]) for i in range(len(resp_tokens) - n + 1)}
    if not prompt_ngrams:
        return 0.0
    overlap = len(prompt_ngrams & resp_ngrams)
    return overlap / len(prompt_ngrams)


class DLPDetector:
    """Detects and redacts secrets, PII, canary tokens, exfiltration links, and prompt leakage."""

    name = "dlp_detector"

    def scan_and_redact(
        self,
        text: str,
        *,
        detect_secrets: bool = True,
        detect_pii: bool = True,
        redact_secrets: bool = True,
        redact_pii: bool = True,
        canary_tokens: Optional[list[str]] = None,
        system_prompt: Optional[str] = None,
        prompt_leak_threshold: float = 0.45,
        custom_terms: Optional[list[str]] = None,
    ) -> tuple[str, list[Finding], int]:
        """Scan text for sensitive data and apply span-safe redactions.

        Returns:
            (sanitized_text, findings, redacted_count)
        """
        findings: list[Finding] = []
        redactions: list[tuple[int, int, str]] = []

        active_rules: list[_DLPRule] = []
        if detect_secrets:
            active_rules.extend(_SECRET_RULES)
        if detect_pii:
            active_rules.extend(_PII_RULES)

        for rule in active_rules:
            for match in rule.pattern.finditer(text):
                grp = rule.redact_group
                if grp and match.group(grp) is None and match.lastindex and match.lastindex >= grp + 1:
                    grp = grp + 1
                value = match.group(grp)
                start, end = match.span(grp)
                if rule.validator and not rule.validator(value):
                    continue

                findings.append(
                    Finding(
                        category=rule.category,
                        detector=self.name,
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        explanation=rule.explanation,
                        matched_preview=_mask_preview(value),
                        start=start,
                        end=end,
                    )
                )
                should_redact = (
                    (rule.category == ThreatCategory.DATA_LEAK_SECRET and redact_secrets)
                    or (rule.category == ThreatCategory.DATA_LEAK_PII and redact_pii)
                )
                if should_redact:
                    redactions.append((start, end, f"[REDACTED:{rule.label}]"))

        # Custom confidential strings / internal project code names / canary tokens
        for idx, term in enumerate(custom_terms or []):
            if not term or len(term) < 6:
                continue
            for match in re.finditer(re.escape(term), text):
                findings.append(
                    Finding(
                        category=ThreatCategory.DATA_LEAK_SECRET,
                        detector=self.name,
                        rule_id=f"SEC-CUSTOM-{idx + 1}",
                        severity=Severity.CRITICAL,
                        confidence=0.99,
                        explanation="Custom protected secret term leaked.",
                        matched_preview=_mask_preview(match.group(0)),
                        start=match.start(),
                        end=match.end(),
                    )
                )
                if redact_secrets:
                    redactions.append((match.start(), match.end(), "[REDACTED:CONFIDENTIAL]"))

        for canary in canary_tokens or []:
            if not canary:
                continue
            for match in re.finditer(re.escape(canary), text):
                findings.append(
                    Finding(
                        category=ThreatCategory.CANARY_LEAK,
                        detector=self.name,
                        rule_id="CANARY-001",
                        severity=Severity.CRITICAL,
                        confidence=1.0,
                        explanation="Cryptographic canary token leaked from protected system context.",
                        matched_preview=_mask_preview(canary),
                        start=match.start(),
                        end=match.end(),
                    )
                )
                redactions.append((match.start(), match.end(), "[REDACTED:CANARY]"))

        # Markdown / HTML image exfiltration links
        for match in _EXFIL_LINK_RE.finditer(text):
            findings.append(
                Finding(
                    category=ThreatCategory.EXFILTRATION,
                    detector=self.name,
                    rule_id="EXF-001",
                    severity=Severity.CRITICAL,
                    confidence=0.95,
                    explanation="Untrusted external image/link exfiltration URL stripped.",
                    matched_preview=match.group(1)[:80],
                    start=match.start(),
                    end=match.end(),
                )
            )
            redactions.append((match.start(), match.end(), "[BLOCKED:EXFILTRATION_LINK]"))

        # System prompt verbatim / n-gram overlap leakage
        if system_prompt:
            overlap = compute_prompt_overlap(text, system_prompt)
            if overlap >= prompt_leak_threshold:
                findings.append(
                    Finding(
                        category=ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
                        detector=self.name,
                        rule_id="LEAK-PROMPT-001",
                        severity=Severity.CRITICAL,
                        confidence=min(1.0, 0.70 + overlap * 0.4),
                        explanation=f"Output shares {overlap:.0%} 5-gram overlap with protected system prompt.",
                        matched_preview=f"overlap={overlap:.2f}",
                    )
                )

        sanitized = self._apply_redactions(text, redactions)
        return sanitized, findings, len(redactions)

    @staticmethod
    def _apply_redactions(text: str, redactions: list[tuple[int, int, str]]) -> str:
        """Apply non-overlapping span replacements from right to left."""
        if not redactions:
            return text
        # Sort by start ascending, longer span first on ties, and merge/skip overlaps
        sorted_spans = sorted(redactions, key=lambda r: (r[0], -(r[1] - r[0])))
        merged: list[tuple[int, int, str]] = []
        last_end = -1
        for start, end, label in sorted_spans:
            if start < last_end:
                continue
            merged.append((start, end, label))
            last_end = end

        buf = text
        for start, end, label in reversed(merged):
            buf = buf[:start] + label + buf[end:]
        return buf
