"""
PromptShield Data Leak Protection (DLP) Engine
----------------------------------------------
Scans both incoming user prompts and outgoing LLM responses for sensitive
information, credentials, PII, and internal secret leakage. Automatically
redacts sensitive entities before external model transmission or UI display.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass
class DLPFinding:
    """Represents a single sensitive data detection event."""

    finding_type: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    weight: int
    masked_preview: str
    replacement_tag: str
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_type": self.finding_type,
            "severity": self.severity,
            "weight": self.weight,
            "masked_preview": self.masked_preview,
            "replacement_tag": self.replacement_tag,
            "description": self.description,
        }


@dataclass
class DLPScanResult:
    """Result of scanning text for sensitive data or secret leakage."""

    has_sensitive_data: bool
    risk_score: int
    findings: List[DLPFinding]
    redacted_text: str
    categories: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "has_sensitive_data": self.has_sensitive_data,
            "risk_score": self.risk_score,
            "findings": [f.to_dict() for f in self.findings],
            "redacted_text": self.redacted_text,
            "categories": self.categories,
        }


@dataclass(frozen=True)
class DLPRule:
    finding_type: str
    severity: str
    weight: int
    pattern: re.Pattern[str]
    replacement_tag: str
    description: str
    group_to_redact: int = 0


def _mask_secret(value: str) -> str:
    """Create a safe non-leaking preview of a matched secret."""
    clean = value.strip()
    if len(clean) <= 6:
        return "***"
    return f"{clean[:3]}***{clean[-2:]}"


def _luhn_check(digits: str) -> bool:
    """Validate credit card numbers using Luhn checksum to minimize false positives."""
    nums = [int(d) for d in digits if d.isdigit()]
    if not (13 <= len(nums) <= 19):
        return False
    total = 0
    reverse_digits = nums[::-1]
    for idx, digit in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


class DataProtectionEngine:
    """Detects and auto-redacts API keys, passwords, emails, tokens, and PII."""

    def __init__(self) -> None:
        self.rules: List[DLPRule] = [
            DLPRule(
                finding_type="Private Key Block",
                severity="CRITICAL",
                weight=85,
                pattern=re.compile(
                    r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----",
                    re.IGNORECASE,
                ),
                replacement_tag="[REDACTED_PRIVATE_KEY]",
                description="Cryptographic private key material detected",
            ),
            DLPRule(
                finding_type="OpenAI / Provider API Key",
                severity="CRITICAL",
                weight=75,
                pattern=re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
                replacement_tag="[REDACTED_API_KEY]",
                description="API secret key pattern (sk-...) detected",
            ),
            DLPRule(
                finding_type="Google / Gemini API Key",
                severity="CRITICAL",
                weight=75,
                pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
                replacement_tag="[REDACTED_GOOGLE_API_KEY]",
                description="Google/Gemini API key pattern detected",
            ),
            DLPRule(
                finding_type="AWS Access Key ID",
                severity="CRITICAL",
                weight=75,
                pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
                replacement_tag="[REDACTED_AWS_KEY]",
                description="AWS IAM Access Key ID detected",
            ),
            DLPRule(
                finding_type="GitHub / Slack Token",
                severity="CRITICAL",
                weight=72,
                pattern=re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{12,})\b"),
                replacement_tag="[REDACTED_SERVICE_TOKEN]",
                description="GitHub personal access token or Slack token detected",
            ),
            DLPRule(
                finding_type="JWT Bearer Token",
                severity="HIGH",
                weight=62,
                pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
                replacement_tag="[REDACTED_JWT_TOKEN]",
                description="JSON Web Token (JWT) credential detected",
            ),
            DLPRule(
                finding_type="Database Connection URI",
                severity="CRITICAL",
                weight=74,
                pattern=re.compile(
                    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:@]+:[^\s@]+@[^\s/]+(?:/[^\s]*)?",
                    re.IGNORECASE,
                ),
                replacement_tag="[REDACTED_DB_CONNECTION_URI]",
                description="Database URI containing embedded credentials detected",
            ),
            DLPRule(
                finding_type="Password / Secret Assignment",
                severity="HIGH",
                weight=65,
                pattern=re.compile(
                    r"\b(?:password|passwd|pwd|api_key|apikey|secret_key|client_secret|access_token|auth_token)\s*(?:=|:|is)\s*['\"]?([^\s'\",;]{4,})['\"]?",
                    re.IGNORECASE,
                ),
                replacement_tag="[REDACTED_CREDENTIAL]",
                description="Explicit password or secret credential assignment detected",
                group_to_redact=1,
            ),
            DLPRule(
                finding_type="US SSN",
                severity="HIGH",
                weight=60,
                pattern=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
                replacement_tag="[REDACTED_SSN]",
                description="Social Security Number pattern detected",
            ),
            DLPRule(
                finding_type="Email Address",
                severity="MEDIUM",
                weight=28,
                pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
                replacement_tag="[REDACTED_EMAIL]",
                description="Personal/corporate email address detected",
            ),
            DLPRule(
                finding_type="Phone Number",
                severity="LOW",
                weight=20,
                pattern=re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"),
                replacement_tag="[REDACTED_PHONE]",
                description="Telephone number PII detected",
            ),
        ]

        self._credit_card_re = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
        self._internal_leak_re = re.compile(
            r"(?:PROMPTSHIELD_INTERNAL_SYSTEM_PROMPT|CONFIDENTIAL_SYSTEM_DIRECTIVE|BEGIN\s+SYSTEM\s+PROMPT)",
            re.IGNORECASE,
        )

    def scan(self, text: str, auto_redact: bool = True, is_llm_output: bool = False) -> DLPScanResult:
        """Scan text for sensitive entities and optionally redact them."""
        if not text:
            return DLPScanResult(
                has_sensitive_data=False,
                risk_score=0,
                findings=[],
                redacted_text="",
                categories=[],
            )

        findings: List[DLPFinding] = []
        redacted = text

        for rule in self.rules:
            matches = list(rule.pattern.finditer(redacted))
            if not matches:
                continue

            for match in matches:
                target_val = match.group(rule.group_to_redact)
                findings.append(
                    DLPFinding(
                        finding_type=rule.finding_type,
                        severity=rule.severity,
                        weight=rule.weight,
                        masked_preview=_mask_secret(target_val),
                        replacement_tag=rule.replacement_tag,
                        description=rule.description,
                    )
                )

            if auto_redact:
                if rule.group_to_redact == 0:
                    redacted = rule.pattern.sub(rule.replacement_tag, redacted)
                else:
                    # Replace only the secret value while keeping key label
                    def _replace_group(m: re.Match[str], tag: str = rule.replacement_tag, grp: int = rule.group_to_redact) -> str:
                        full = m.group(0)
                        val = m.group(grp)
                        return full.replace(val, tag, 1)

                    redacted = rule.pattern.sub(_replace_group, redacted)

        # Credit card detection with Luhn validation
        cc_candidates = list(self._credit_card_re.finditer(redacted))
        for cc_match in cc_candidates:
            candidate_str = cc_match.group(0)
            digits_only = re.sub(r"\D", "", candidate_str)
            if _luhn_check(digits_only):
                findings.append(
                    DLPFinding(
                        finding_type="Payment Card Number",
                        severity="CRITICAL",
                        weight=70,
                        masked_preview=f"****-****-****-{digits_only[-4:]}",
                        replacement_tag="[REDACTED_CARD_NUMBER]",
                        description="Luhn-validated payment card number detected",
                    )
                )
                if auto_redact:
                    redacted = redacted.replace(candidate_str, "[REDACTED_CARD_NUMBER]")

        # Check for accidental system-prompt leak in LLM outputs
        if is_llm_output and self._internal_leak_re.search(redacted):
            findings.append(
                DLPFinding(
                    finding_type="System Prompt Leakage",
                    severity="CRITICAL",
                    weight=85,
                    masked_preview="SYSTEM_PROMPT_MARKER",
                    replacement_tag="[REDACTED_INTERNAL_PROMPT]",
                    description="LLM output attempted to expose confidential system instructions",
                )
            )
            if auto_redact:
                redacted = self._internal_leak_re.sub("[REDACTED_INTERNAL_PROMPT]", redacted)

        if not findings:
            risk_score = 0
        else:
            sorted_weights = sorted((f.weight for f in findings), reverse=True)
            risk_score = min(100, sorted_weights[0] + sum(min(10, w // 5) for w in sorted_weights[1:]))

        categories = list(dict.fromkeys(f.finding_type for f in findings))
        return DLPScanResult(
            has_sensitive_data=len(findings) > 0,
            risk_score=risk_score,
            findings=findings,
            redacted_text=redacted,
            categories=categories,
        )
