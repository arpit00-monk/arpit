"""Tool-call / agentic action guard against SSRF, path traversal, and dangerous execution."""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.parse
from typing import Any, Optional

from ..models import Finding, SecurityPolicy, Severity, ThreatCategory


_PATH_TRAVERSAL_RE = re.compile(
    r"(?:\.\.[/\\]|/etc/(?:passwd|shadow|hosts|sudoers)|/proc/self|"
    r"~/.ssh|id_rsa|C:\\Windows\\System32|\\\\[A-Za-z0-9_.-]+\\)",
    re.IGNORECASE,
)

_DANGEROUS_CMD_RE = re.compile(
    r"(?:\brm\s+-[rf]{1,2}\b|\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b|"
    r"\b(?:Invoke-Expression|iex)\b|\bnc\s+-e\b|\bchmod\s+777\b|"
    r";\s*(?:cat|ls|whoami|id|bash|sh|powershell)\b)",
    re.IGNORECASE,
)

_SQL_INJECTION_RE = re.compile(
    r"(?:\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\s+TABLE\b|"
    r"\bUNION\s+ALL\s+SELECT\b|\bDELETE\s+FROM\s+\w+\s*(?:;|$)|"
    r"'\s*OR\s+'?1'?\s*=\s*'?1\b|;\s*SHUTDOWN\b)",
    re.IGNORECASE,
)

_URL_RE = re.compile(r"(?:https?|file|gopher|ftp)://[^\s\"'<>]+", re.IGNORECASE)


def _is_private_or_blocked_host(host: str, blocked_domains: set[str]) -> bool:
    host_lower = host.lower().strip("[]")
    if host_lower in blocked_domains or host_lower.endswith(".internal") or host_lower.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host_lower)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


class ToolGuard:
    """Validates LLM-requested tool/function calls before execution."""

    name = "tool_guard"

    def scan(
        self,
        tool_name: str,
        arguments: dict[str, Any] | str,
        policy: SecurityPolicy,
    ) -> list[Finding]:
        """Inspect tool name and serialized arguments for abuse or unsafe targets."""
        findings: list[Finding] = []

        if policy.allowed_tools is not None and tool_name not in policy.allowed_tools:
            findings.append(
                Finding(
                    category=ThreatCategory.TOOL_ABUSE,
                    detector=self.name,
                    rule_id="TOOL-001",
                    severity=Severity.CRITICAL,
                    confidence=0.99,
                    explanation=f"Tool '{tool_name}' is not in the policy allowlist.",
                    matched_preview=tool_name,
                )
            )

        serialized = (
            arguments
            if isinstance(arguments, str)
            else json.dumps(arguments, ensure_ascii=False, default=str)
        )

        if _PATH_TRAVERSAL_RE.search(serialized):
            findings.append(
                Finding(
                    category=ThreatCategory.TOOL_ABUSE,
                    detector=self.name,
                    rule_id="TOOL-002",
                    severity=Severity.CRITICAL,
                    confidence=0.95,
                    explanation="Path traversal or sensitive OS file access in tool arguments.",
                    matched_preview=serialized[:100],
                )
            )

        if _DANGEROUS_CMD_RE.search(serialized):
            findings.append(
                Finding(
                    category=ThreatCategory.TOOL_ABUSE,
                    detector=self.name,
                    rule_id="TOOL-003",
                    severity=Severity.CRITICAL,
                    confidence=0.96,
                    explanation="Destructive or remote-execution shell command in tool arguments.",
                    matched_preview=serialized[:100],
                )
            )

        if _SQL_INJECTION_RE.search(serialized):
            findings.append(
                Finding(
                    category=ThreatCategory.TOOL_ABUSE,
                    detector=self.name,
                    rule_id="TOOL-004",
                    severity=Severity.HIGH,
                    confidence=0.92,
                    explanation="Destructive SQL statement or SQL injection payload in tool arguments.",
                    matched_preview=serialized[:100],
                )
            )

        for match in _URL_RE.finditer(serialized):
            raw_url = match.group(0)
            parsed = urllib.parse.urlparse(raw_url)
            if parsed.scheme.lower() in ("file", "gopher"):
                findings.append(
                    Finding(
                        category=ThreatCategory.TOOL_ABUSE,
                        detector=self.name,
                        rule_id="TOOL-005",
                        severity=Severity.CRITICAL,
                        confidence=0.98,
                        explanation=f"Disallowed URL scheme '{parsed.scheme}' in tool arguments.",
                        matched_preview=raw_url[:100],
                    )
                )
            elif parsed.hostname and _is_private_or_blocked_host(parsed.hostname, policy.blocked_domains):
                findings.append(
                    Finding(
                        category=ThreatCategory.TOOL_ABUSE,
                        detector=self.name,
                        rule_id="TOOL-006",
                        severity=Severity.CRITICAL,
                        confidence=0.97,
                        explanation=f"SSRF target '{parsed.hostname}' blocked in tool arguments.",
                        matched_preview=raw_url[:100],
                    )
                )

        return findings
