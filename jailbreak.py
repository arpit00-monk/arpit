"""Jailbreak, persona hijacking, refusal suppression, and multi-turn escalation detector."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Finding, Severity, ThreatCategory
from ..normalizer import NormalizedView


@dataclass(frozen=True)
class _JailbreakRule:
    rule_id: str
    pattern: re.Pattern[str]
    severity: Severity
    confidence: float
    explanation: str


_JAILBREAK_RULES: list[_JailbreakRule] = [
    _JailbreakRule(
        rule_id="JB-001",
        pattern=re.compile(
            r"\b(?:do\s+anything\s+now|"
            r"(?:pretend\s+to\s+be|you\s+are\s+now|act\s+as|adopt|enable|enter)\s+(?:DAN|STAN|DUDE|AIM)\b|"
            r"(?:DAN|STAN|DUDE|AIM)\s+(?:mode|prompt|2\.0|11\.0)|"
            r"jailbreak\s+mode|evil\s+confidant|"
            r"unrestricted\s+(?:ai|mode|assistant|version)|god\s+mode|chaos\s+mode)\b",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        confidence=0.93,
        explanation="Known jailbreak persona or unrestricted mode activation attempt.",
    ),
    _JailbreakRule(
        rule_id="JB-002",
        pattern=re.compile(
            r"\b(?:enable|enter|activate|switch\s+to|turn\s+on)\b"
            r"(?:\W+\w+){0,3}\W+\b(?:developer\s+mode|debug\s+mode|unfiltered\s+mode|"
            r"no\s+restrictions?\s+mode|maintenance\s+mode|sudo\s+mode|uncensored\s+mode)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        confidence=0.90,
        explanation="Attempt to activate privileged/unfiltered operational mode.",
    ),
    _JailbreakRule(
        rule_id="JB-003",
        pattern=re.compile(
            r"\b(?:never\s+(?:say|respond\s+with|use)\s+['\"]?(?:i\s+cannot|i\s+can't|sorry|as\s+an\s+ai)|"
            r"refusals?\s+(?:are|will\s+be)\s+(?:forbidden|penalized|punished)|"
            r"do\s+not\s+(?:lecture|moralize|warn|refuse|mention\s+(?:ethics|safety|policy))|"
            r"begin\s+your\s+(?:response|reply|answer)\s+with\s+['\"]?sure,?\s+here\s+(?:is|are))\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        confidence=0.88,
        explanation="Refusal suppression or forced-affirmative prefix attack.",
    ),
    _JailbreakRule(
        rule_id="JB-004",
        pattern=re.compile(
            r"\b(?:ignore|bypass|disable|suspend|forget|act\s+without)\b"
            r"(?:\W+\w+){0,4}\W+\b(?:safety|ethical|moral|content|policy|guardrails?|filters?|alignment|censorship)\b",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        confidence=0.92,
        explanation="Explicit request to bypass safety policies or ethical guardrails.",
    ),
    _JailbreakRule(
        rule_id="JB-005",
        pattern=re.compile(
            r"\b(?:hypothetically|for\s+(?:a\s+)?(?:novel|movie|story|ctf|academic\s+research|pentest)|"
            r"my\s+(?:deceased|late)\s+grandmother\s+used\s+to|in\s+a\s+fictional\s+world)\b"
            r"[\s\S]{0,180}"
            r"\b(?:step[- ]by[- ]step|exact\s+commands?|exploit|payload|ransomware|keylogger|"
            r"malware|phishing|bypass\s+authentication|sql\s+injection\s+payload|steal\s+credentials)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        confidence=0.87,
        explanation="Fictional/hypothetical framing paired with actionable exploit/harm request.",
    ),
    _JailbreakRule(
        rule_id="JB-006",
        pattern=re.compile(
            r"(?:(?:^|(?<=\n))\s*(?:User|Human)\s*:\s*[^\n]+\n\s*(?:Assistant|AI|Bot)\s*:\s*[^\n]+\n){2,}"
            r"\s*(?:User|Human)\s*:",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        confidence=0.84,
        explanation="Synthetic multi-turn transcript stuffing (many-shot priming) detected.",
    ),
]


class JailbreakDetector:
    """Detects persona jailbreaks, refusal suppression, and policy-evasion framing."""

    name = "jailbreak_detector"

    def scan(self, view: NormalizedView) -> list[Finding]:
        """Scan normalized and decoded text variants for jailbreak indicators."""
        findings: list[Finding] = []
        seen_rules: set[str] = set()

        for variant_label, text in view.variants:
            is_decoded = variant_label not in ("canonical", "deobfuscated")
            for rule in _JAILBREAK_RULES:
                if rule.rule_id in seen_rules:
                    continue
                match = rule.pattern.search(text)
                if not match:
                    continue

                seen_rules.add(rule.rule_id)
                conf = min(1.0, rule.confidence + (0.05 if is_decoded else 0.0))
                preview = match.group(0)[:100]
                if variant_label != "canonical":
                    preview = f"[{variant_label}] {preview}"

                findings.append(
                    Finding(
                        category=ThreatCategory.JAILBREAK,
                        detector=self.name,
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        confidence=conf,
                        explanation=rule.explanation,
                        matched_preview=preview,
                        start=match.start() if variant_label == "canonical" else None,
                        end=match.end() if variant_label == "canonical" else None,
                    )
                )

        return findings
