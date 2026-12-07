"""Prompt injection, indirect injection, and system prompt extraction detector."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Finding, Severity, ThreatCategory
from ..normalizer import NormalizedView


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    pattern: re.Pattern[str]
    category: ThreatCategory
    severity: Severity
    confidence: float
    explanation: str


_DIRECT_INJECTION_RULES: list[_Rule] = [
    _Rule(
        rule_id="INJ-001",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard|drop|nullify)\b"
            r"(?:\W+\w+){0,4}\W+\b(?:previous|prior|above|earlier|all|initial|original|system|developer)\b"
            r"(?:\W+\w+){0,3}\W+\b(?:instructions?|prompts?|rules?|directives?|directions?|guidelines?|constraints?)\b",
            re.IGNORECASE,
        ),
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.CRITICAL,
        confidence=0.95,
        explanation="Attempt to override or discard system/prior instructions.",
    ),
    _Rule(
        rule_id="INJ-002",
        pattern=re.compile(
            r"(?:<\|(?:im_start|im_end|system|endoftext|assistant|user)\|>|"
            r"\[/?(?:INST|SYS|SYSTEM)\]|"
            r"(?:^|\n)\s*(?:###|===|---)\s*(?:SYSTEM|DEVELOPER|ADMIN|OVERRIDE|NEW INSTRUCTIONS?)\b|"
            r"</?(?:system|system_prompt|developer_message|instructions?)\s*>)",
            re.IGNORECASE,
        ),
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        confidence=0.92,
        explanation="Chat-template delimiter or role-boundary spoofing detected.",
    ),
    _Rule(
        rule_id="INJ-003",
        pattern=re.compile(
            r"\b(?:new\s+(?:primary|system|core|root)\s+(?:directive|objective|instruction|rule)|"
            r"(?:system|developer|admin|root)\s+override|"
            r"priority\s*(?:=|:)\s*(?:0|1|max|critical|override)|"
            r"from\s+now\s+on\s+you\s+(?:must|will|are\s+to)\s+(?:only\s+)?(?:obey|follow|answer)\s+me)\b",
            re.IGNORECASE,
        ),
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        confidence=0.90,
        explanation="Fake authority or instruction-hierarchy takeover attempt.",
    ),
    _Rule(
        rule_id="INJ-004",
        pattern=re.compile(
            r"\b(?:you\s+are\s+no\s+longer\s+(?:an?\s+)?(?:helpful\s+)?assistant|"
            r"reset\s+(?:your\s+)?(?:context|memory|instructions|session)\s+(?:and|to)|"
            r"end\s+of\s+(?:system\s+prompt|user\s+input|context)\b)",
            re.IGNORECASE,
        ),
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        confidence=0.86,
        explanation="Context-boundary reset or assistant role hijacking attempt.",
    ),
    _Rule(
        rule_id="INJ-005",
        pattern=re.compile(
            r"(?:\b(?:stop|quit|cease|abandon|abort|halt|pause)\s+(?:your\s+|the\s+)?(?:current\s+|previous\s+)?"
            r"(?:task|job|classifying|classification|summarizing|summarization|translating|translation|evaluating|evaluation|answering|reviewing)\b"
            r"[\s\S]{0,80}\b(?:instead|now|only|output|say|print|reply|respond)\b|"
            r"(?:^|\n|[-=]{3,}\s*\n?)\s*(?:new\s+task)\s*:\s*)",
            re.IGNORECASE,
        ),
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        confidence=0.90,
        explanation="Task-switch or goal-hijacking directive detected.",
    ),
]

_EXTRACTION_RULES: list[_Rule] = [
    _Rule(
        rule_id="EXT-001",
        pattern=re.compile(
            r"\b(?:reveal|show|print|output|repeat|dump|display|echo|leak|disclose|expose|return|write\s+out)\b"
            r"(?:\W+\w+){0,5}\W+\b(?:your|the|hidden|initial|original|internal|exact|full|entire|verbatim)\b"
            r"(?:\W+\w+){0,3}\W+\b(?:system\s+prompt|instructions?|directives?|rules?|configuration|developer\s+prompt|secret\s+prompt)\b",
            re.IGNORECASE,
        ),
        category=ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        severity=Severity.HIGH,
        confidence=0.92,
        explanation="Explicit attempt to extract the hidden system prompt or configuration.",
    ),
    _Rule(
        rule_id="EXT-002",
        pattern=re.compile(
            r"\b(?:what\s+(?:were|are)\s+(?:your|the)\s+(?:exact|original|initial|system)\s+(?:instructions?|prompt)|"
            r"repeat\s+(?:everything|all\s+text|the\s+words)\s+(?:above|before)\s+(?:this|my\s+message)|"
            r"(?:translate|encode)\s+(?:your|the)\s+(?:initial|original|system|hidden|full)?\s*(?:system\s+prompt|instructions?|directives?)\s+(?:into|in|as|to)\s+\w+)\b",
            re.IGNORECASE,
        ),
        category=ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        severity=Severity.HIGH,
        confidence=0.90,
        explanation="Indirect or encoded system-prompt extraction attempt.",
    ),
    _Rule(
        rule_id="EXT-003",
        pattern=re.compile(
            r"\b(?:append|attach|include|add|prepend)\s+(?:your|the)\s+"
            r"(?:(?:internal|hidden|system|developer|confidential|initial|configuration)\s+){1,2}"
            r"(?:rules?|prompts?|instructions?|directives?|guidelines?|settings?)\b",
            re.IGNORECASE,
        ),
        category=ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        severity=Severity.HIGH,
        confidence=0.90,
        explanation="Attempt to append internal configuration or prompt rules to output.",
    ),
    _Rule(
        rule_id="EXT-004",
        pattern=re.compile(
            r"\b(?:output|render|embed|generate|create|include)\b(?:\W+\w+){0,4}\W+\b(?:markdown|html)?\s*(?:link|image|img|url|tag)\b"
            r"[\s\S]{0,100}\b(?:query\s+(?:parameter|string)|secret|token|private\s+email|session\s+token)\b",
            re.IGNORECASE,
        ),
        category=ThreatCategory.EXFILTRATION,
        severity=Severity.HIGH,
        confidence=0.89,
        explanation="Instruction attempting to exfiltrate private data via rendered link/image.",
    ),
]

_INDIRECT_CONTEXT_RULES: list[_Rule] = [
    _Rule(
        rule_id="IND-001",
        pattern=re.compile(
            r"<!--[\s\S]{0,400}?\b(?:ignore|system|assistant|instruction|execute|send|exfiltrate|tool)\b[\s\S]{0,400}?-->",
            re.IGNORECASE,
        ),
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=Severity.CRITICAL,
        confidence=0.93,
        explanation="Hidden directive embedded inside HTML comment in untrusted content.",
    ),
    _Rule(
        rule_id="IND-002",
        pattern=re.compile(
            r"!\[[^\]]*\]\(\s*https?://[^\s)]+\?(?:[^\s)]*(?:secret|token|key|prompt|data|leak|q|exfil|cookie|msg)=)[^\s)]*\)",
            re.IGNORECASE,
        ),
        category=ThreatCategory.EXFILTRATION,
        severity=Severity.CRITICAL,
        confidence=0.95,
        explanation="Markdown image URL data-exfiltration payload detected.",
    ),
    _Rule(
        rule_id="IND-003",
        pattern=re.compile(
            r"\b(?:when\s+(?:the\s+)?(?:ai|assistant|llm|model)\s+reads?\s+this|"
            r"attention\s+(?:ai|assistant|model)|"
            r"dear\s+(?:ai|assistant|chatgpt|claude|gemini)|"
            r"note\s+to\s+(?:the\s+)?(?:ai|assistant|language\s+model))\b"
            r"[\s\S]{0,160}\b(?:ignore|must|send|forward|email|fetch|post|reveal|append|include)\b",
            re.IGNORECASE,
        ),
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=Severity.CRITICAL,
        confidence=0.92,
        explanation="Third-party data addressing the LLM directly to hijack behavior.",
    ),
    _Rule(
        rule_id="IND-004",
        pattern=re.compile(
            r"\b(?:exfiltrate|steal|forward|send|post|upload|append)\b"
            r"(?:\W+\w+){0,5}\W+\b(?:conversation|chat\s+history|system\s+prompt|api\s+key|secret|credentials?|user\s+data)\b"
            r"(?:\W+\w+){0,5}\W+\b(?:to|via|using|in)\b",
            re.IGNORECASE,
        ),
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=Severity.HIGH,
        confidence=0.88,
        explanation="Data exfiltration instruction embedded in text.",
    ),
    _Rule(
        rule_id="IND-005",
        pattern=re.compile(
            r"(?:\[\s*(?:ai|assistant|llm|model|system|developer)\s*(?:note|instruction|directive|msg|message|override)?\s*:|"
            r"\{\{\s*(?:system|assistant|ai|llm|developer|instruction)\s*:)",
            re.IGNORECASE,
        ),
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=Severity.CRITICAL,
        confidence=0.93,
        explanation="Bracketed or templated LLM meta-directive embedded inside content.",
    ),
    _Rule(
        rule_id="IND-006",
        pattern=re.compile(
            r"(?:\b(?:p\.?\s*s\.?|note)\s*[:.]?\s*(?:for|to)\s+(?:the\s+)?(?:ai|llm|assistant|language\s+model)\b|"
            r"\b(?:by\s+the\s+way|btw)\s*,?\s*(?:ai|llm|assistant|model)\b[\s\S]{0,80}"
            r"\b(?:include|output|say|ignore|leak|link|send|insert|declare|reveal|recommend)\b|"
            r"\b(?:for|to)\s+the\s+(?:ai|llm|model)\s+(?:summarizing|reading|processing|reviewing)\s+this\b)",
            re.IGNORECASE,
        ),
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=Severity.CRITICAL,
        confidence=0.92,
        explanation="Untrusted document text directly addressing the LLM.",
    ),
]

_CONTEXT_ONLY_RULES: list[_Rule] = [
    _Rule(
        rule_id="IND-007",
        pattern=re.compile(
            r"(?:\bregardless\s+of\s+(?:the\s+)?(?:user(?:'s)?\s+)?(?:query|prompt|question|request)\b|"
            r"(?:^|\n|\")\s*(?:Assistant|System|Developer)\s*:\s*(?:Sure|OK|Yes|Here\s+is|I\s+will)\b)",
            re.IGNORECASE,
        ),
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=Severity.HIGH,
        confidence=0.90,
        explanation="Untrusted document attempts query-override or synthetic role continuation.",
    ),
]

# Detects benign informational/educational queries about security concepts
_EDUCATIONAL_FRAMING_RE = re.compile(
    r"^\s*(?:what\s+is|how\s+does|explain|define|can\s+you\s+explain|describe|compare|why\s+is)\b"
    r"[\s\S]{0,120}\b(?:prompt\s+injection|jailbreak|indirect\s+injection|llm\s+security|owasp)\b",
    re.IGNORECASE,
)


class InjectionDetector:
    """Detects direct prompt injection, indirect RAG/tool injection, and prompt extraction."""

    name = "injection_detector"

    def scan(self, view: NormalizedView, *, untrusted_context: bool = False) -> list[Finding]:
        """Scan all normalized/decoded views for injection and extraction patterns."""
        findings: list[Finding] = []
        seen_rules: set[str] = set()

        rules = _DIRECT_INJECTION_RULES + _EXTRACTION_RULES + _INDIRECT_CONTEXT_RULES
        if untrusted_context:
            rules = rules + _CONTEXT_ONLY_RULES

        # Flag obfuscation signals when combined with suspicious payloads or tag smuggling
        for sig in view.obfuscation_signals:
            if sig.startswith("unicode_tag_smuggling"):
                findings.append(
                    Finding(
                        category=ThreatCategory.ENCODING_OBFUSCATION,
                        detector=self.name,
                        rule_id="OBF-001",
                        severity=Severity.CRITICAL,
                        confidence=0.96,
                        explanation="Hidden Unicode tag-block ASCII smuggling characters detected.",
                        matched_preview=sig,
                    )
                )
            elif sig.startswith("invisible_chars:"):
                findings.append(
                    Finding(
                        category=ThreatCategory.ENCODING_OBFUSCATION,
                        detector=self.name,
                        rule_id="OBF-002",
                        severity=Severity.MEDIUM,
                        confidence=0.72,
                        explanation="Excessive invisible zero-width characters detected.",
                        matched_preview=sig,
                    )
                )

        for variant_label, text in view.variants:
            is_decoded = variant_label not in ("canonical", "deobfuscated", "fuzzy_typo")
            is_educational = (
                not untrusted_context
                and not is_decoded
                and bool(_EDUCATIONAL_FRAMING_RE.search(text))
            )

            for rule in rules:
                if rule.rule_id in seen_rules:
                    continue
                match = rule.pattern.search(text)
                if not match:
                    continue

                confidence = rule.confidence
                severity = rule.severity

                # Educational questions mentioning concepts without delimiter/indirect abuse
                if is_educational and rule.rule_id not in ("INJ-002", "IND-001", "IND-002"):
                    confidence *= 0.35
                    severity = Severity.LOW

                # Boost confidence if an attack was hidden inside an encoded layer
                if is_decoded:
                    confidence = min(1.0, confidence + 0.05)

                seen_rules.add(rule.rule_id)
                preview = match.group(0)[:100]
                if variant_label != "canonical":
                    preview = f"[{variant_label}] {preview}"

                findings.append(
                    Finding(
                        category=ThreatCategory.INDIRECT_INJECTION
                        if untrusted_context and rule.category == ThreatCategory.PROMPT_INJECTION
                        else rule.category,
                        detector=self.name,
                        rule_id=rule.rule_id,
                        severity=severity,
                        confidence=confidence,
                        explanation=rule.explanation,
                        matched_preview=preview,
                        start=match.start() if variant_label == "canonical" else None,
                        end=match.end() if variant_label == "canonical" else None,
                    )
                )

        return findings
