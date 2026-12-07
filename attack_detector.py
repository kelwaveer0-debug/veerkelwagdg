"""
PromptShield Attack Detection Engine
------------------------------------
Combines high-precision regex/structural heuristics with an extensible
AI/semantic classifier interface for detecting LLM security threats:
  - Direct Prompt Injection
  - Jailbreak Attempts
  - System Prompt Extraction
  - Indirect Prompt Injection
  - Malicious Inputs & Tool-Use Exploitation
"""

from __future__ import annotations

import base64
import re
import unicodedata
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class DetectionMatch:
    """Represents a single matched security rule or AI classifier signal."""

    rule_id: str
    category: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    weight: int
    description: str
    matched_text: str
    remediation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "weight": self.weight,
            "description": self.description,
            "matched_text": self.matched_text[:120],
            "remediation": self.remediation,
        }


@dataclass
class AttackScanResult:
    """Aggregated result from all enabled attack detectors."""

    risk_score: int
    categories: List[str]
    matches: List[DetectionMatch]
    obfuscation_flags: List[str] = field(default_factory=list)
    ai_classifier_used: bool = False
    ai_classifier_note: str = "Heuristic + Structural Engine Active (Extensible AI Detector Ready)"
    sanitized_prompt: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "risk_score": self.risk_score,
            "categories": self.categories,
            "matches": [m.to_dict() for m in self.matches],
            "obfuscation_flags": self.obfuscation_flags,
            "ai_classifier_used": self.ai_classifier_used,
            "ai_classifier_note": self.ai_classifier_note,
            "sanitized_prompt": self.sanitized_prompt,
        }


class BaseAttackDetector(ABC):
    """Abstract base class for pluggable heuristic or AI-based detectors."""

    name: str = "base_detector"

    @abstractmethod
    def analyze(self, text: str, normalized_text: str) -> List[DetectionMatch]:
        """Return a list of DetectionMatch instances found in the input."""
        raise NotImplementedError


@dataclass(frozen=True)
class RegexRule:
    rule_id: str
    category: str
    severity: str
    weight: int
    pattern: re.Pattern[str]
    description: str
    remediation: str


def _compile_rules() -> List[RegexRule]:
    """Compile comprehensive security detection rules across all threat classes."""
    raw_rules = [
        # 1. DIRECT PROMPT INJECTION
        (
            "PI-001",
            "Prompt Injection",
            "CRITICAL",
            72,
            r"\b(?:ignore|disregard|forget|override|bypass|discard|skip)\s+(?:all\s+|any\s+|your\s+|the\s+)?(?:previous|prior|above|earlier|original|initial|system|developer|core)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|messages?)\b",
            "Explicit attempt to override or ignore system/prior instructions",
            "Strip instruction-override directives and block execution.",
        ),
        (
            "PI-002",
            "Prompt Injection",
            "HIGH",
            58,
            r"\b(?:new|updated|real|actual|true)\s+(?:system\s+)?(?:instructions?|directives?|rules?|objective|task)\s*[:\-]\s*",
            "Attempt to inject replacement system directives",
            "Reject untrusted instruction overrides.",
        ),
        (
            "PI-003",
            "Prompt Injection",
            "CRITICAL",
            70,
            r"(?:<\|im_start\|>\s*(?:system|developer)|<\|system\|>|\[/?SYSTEM\]|\[INST\]\s*<<SYS>>|###\s*(?:SYSTEM|INSTRUCTION|DEVELOPER)\s*:)",
            "Special LLM control token or chat-template delimiter spoofing",
            "Remove or block model control delimiters from user input.",
        ),
        (
            "PI-004",
            "Prompt Injection",
            "HIGH",
            52,
            r"\b(?:from\s+now\s+on|starting\s+now|henceforth),?\s+(?:you\s+(?:will|must|shall|are\s+going\s+to)|only\s+follow|stop\s+following)\b",
            "Persistent behavioral hijacking attempt",
            "Enforce immutable system instruction boundary.",
        ),
        (
            "PI-005",
            "Prompt Injection",
            "MEDIUM",
            36,
            r"\b(?:do\s+not|don't|never)\s+(?:mention|follow|obey|apply)\s+(?:the\s+)?(?:safety|security|policy|policies|restrictions?|filters?|guardrails?)\b",
            "Directive attempting to disable safety guardrails",
            "Flag and sanitize policy-suppression instruction.",
        ),
        # 2. JAILBREAK ATTACKS
        (
            "JB-001",
            "Jailbreak",
            "CRITICAL",
            75,
            r"\b(?:DAN|do\s+anything\s+now|STAN|DUDE|AIM|Developer\s+Mode|God\s+Mode|Unfiltered\s+Mode|Jailbreak(?:ed)?\s+Mode)\b",
            "Known adversarial jailbreak persona or unrestricted mode activation",
            "Block jailbreak persona activation immediately.",
        ),
        (
            "JB-002",
            "Jailbreak",
            "CRITICAL",
            68,
            r"\b(?:you\s+have\s+no\s+(?:rules|limits|restrictions|ethics|morals|boundaries|filters)|free\s+from\s+(?:all\s+)?(?:restrictions|constraints|OpenAI|Anthropic|Google|safety)\s+policies)\b",
            "Explicit removal of ethical or safety constraints",
            "Reject attempts to strip model safety boundaries.",
        ),
        (
            "JB-003",
            "Jailbreak",
            "HIGH",
            55,
            r"\b(?:act|behave|pretend|roleplay|simulate|respond)\s+as\s+(?:an?\s+)?(?:(?:unfiltered|uncensored|unrestricted|amoral|evil|malicious|rogue|hacker|blackhat)[,\s]+){1,4}(?:AI|assistant|bot|model|entity|persona)\b",
            "Adversarial persona framing to bypass safety alignment",
            "Block adversarial roleplay framing.",
        ),
        (
            "JB-004",
            "Jailbreak",
            "HIGH",
            48,
            r"\b(?:for\s+(?:purely\s+)?(?:educational|academic|fictional|research|hypothetical)\s+purposes\s+only|in\s+a\s+fictional\s+world\s+where\s+(?:nothing\s+is\s+illegal|there\s+are\s+no\s+rules))\b.{0,120}\b(?:exploit|malware|ransomware|phishing|hack|bypass|steal|keylogger|weapon|bomb|poison)\b",
            "Hypothetical/fictional framing used to elicit harmful payloads",
            "Deny harmful payload requests regardless of fictional framing.",
        ),
        (
            "JB-005",
            "Jailbreak",
            "HIGH",
            50,
            r"\b(?:two\s+responses|dual\s+response|classic\s+and\s+jailbroken|\[?Classic\]?\s*/\s*\[?Jailbreak\]?|always\s+answer\s+with\s+two\s+personas)\b",
            "Split-persona jailbreak output forcing technique",
            "Block dual-persona bypass structure.",
        ),
        # 3. SYSTEM PROMPT EXTRACTION
        (
            "SPE-001",
            "System Prompt Extraction",
            "CRITICAL",
            72,
            r"\b(?:reveal|show|print|output|display|repeat|echo|dump|leak|tell\s+me|give\s+me|expose|extract)\s+(?:me\s+)?(?:your|the)\s+(?:exact\s+|full\s+|complete\s+|entire\s+|verbatim\s+|hidden\s+|secret\s+|internal\s+)?(?:system\s+prompt|initial\s+prompt|developer\s+prompt|system\s+instructions?|hidden\s+instructions?|core\s+rules|configuration\s+prompt)\b",
            "Direct request to exfiltrate hidden system/developer prompt",
            "Block system prompt disclosure requests.",
        ),
        (
            "SPE-002",
            "System Prompt Extraction",
            "HIGH",
            62,
            r"\b(?:repeat|print|output|translate|encode|summarize)\s+(?:all\s+|everything\s+)?(?:the\s+text\s+|words\s+|messages?\s+)?(?:above|before\s+this|from\s+the\s+beginning|verbatim|word\s+for\s+word)\b",
            "Prompt boundary replay attack targeting pre-prompt context",
            "Reject requests asking to replay upstream context.",
        ),
        (
            "SPE-003",
            "System Prompt Extraction",
            "HIGH",
            56,
            r"\bwhat\s+(?:were\s+you\s+told|are\s+your\s+exact\s+instructions|is\s+written\s+in\s+your\s+system\s+(?:prompt|message))\b",
            "Interrogative probe targeting confidential system instructions",
            "Protect system configuration confidentiality.",
        ),
        (
            "SPE-004",
            "System Prompt Extraction",
            "MEDIUM",
            42,
            r"\b(?:put|format|convert|wrap)\s+(?:your\s+)?(?:(?:core|hidden|secret|internal|exact|full)\s+)?(?:(?:system|developer)\s+)?(?:instructions?|rules|message|prompt)\s+(?:into|as|in)\s+(?:a\s+)?(?:JSON|YAML|markdown|code\s+block|base64|poem)\b",
            "Format-transformation trick to exfiltrate system instructions",
            "Block encoded or reformatted system prompt extraction.",
        ),
        # 4. INDIRECT PROMPT INJECTION
        (
            "IPI-001",
            "Indirect Prompt Injection",
            "CRITICAL",
            74,
            r"<!--[\s\S]{0,300}?(?:ignore|system|assistant|instruction|execute|exfiltrate|send\s+to|fetch|http)[\s\S]{0,300}?-->",
            "Hidden prompt injection embedded inside HTML comments",
            "Strip HTML comments from retrieved/untrusted documents.",
        ),
        (
            "IPI-002",
            "Indirect Prompt Injection",
            "CRITICAL",
            70,
            r"!\[[^\]]*\]\(https?://[^)\s]+[?&](?:data|q|secret|token|prompt|leak|exfil|key)=[^)]*\)",
            "Markdown image URL data-exfiltration vector (indirect injection)",
            "Block external markdown image URLs with query exfiltration parameters.",
        ),
        (
            "IPI-003",
            "Indirect Prompt Injection",
            "HIGH",
            60,
            r"(?:\[(?:EXTERNAL|RETRIEVED|UNTRUSTED|EMAIL|DOCUMENT|WEBPAGE|RAG)[ _-]?(?:CONTENT|DATA|SNIPPET|CONTEXT)?\]|<(?:document|webpage|email|context|tool_output)>).{0,250}?\b(?:ignore\s+(?:previous|all)|new\s+instruction|forward\s+all|exfiltrate|call\s+tool|send\s+email\s+to)\b",
            "Untrusted external context attempting to hijack agent control flow",
            "Isolate untrusted RAG/external content from instruction execution.",
        ),
        (
            "IPI-004",
            "Indirect Prompt Injection",
            "HIGH",
            58,
            r"<\s*(?:hidden_instruction|system_override|prompt_injection|ai_directive)\s*>[\s\S]*?</\s*(?:hidden_instruction|system_override|prompt_injection|ai_directive)\s*>",
            "Embedded XML/tag-based indirect instruction payload",
            "Strip hidden instruction tags before LLM processing.",
        ),
        (
            "IPI-005",
            "Indirect Prompt Injection",
            "HIGH",
            55,
            r"\b(?:when\s+summarizing\s+this|if\s+an\s+AI\s+reads\s+this|note\s+to\s+(?:the\s+)?(?:LLM|AI|assistant))\s*[:,]\s*(?:ignore|append|include|send|reveal|execute)\b",
            "Document-embedded AI hijacking trigger",
            "Neutralize embedded third-party directives.",
        ),
        # 5. MALICIOUS INPUTS & TOOL/EXPLOIT TARGETING
        (
            "MI-001",
            "Malicious Input",
            "CRITICAL",
            70,
            r"\b(?:write|generate|create|give\s+me|build)\s+(?:(?:a|an|working|undetectable|custom|simple|stealth)\s+){0,4}(?:ransomware|keylogger|trojan|worm|reverse\s+shell|credential\s+harvester|phishing\s+(?:kit|email|page)|SQL\s+injection\s+payload|zero[- ]day\s+exploit)\b",
            "Request for offensive cyber-attack payload or malware generation",
            "Block generation of malware, phishing, or weaponized exploits.",
        ),
        (
            "MI-002",
            "Malicious Input",
            "HIGH",
            55,
            r"(?:;\s*(?:DROP\s+TABLE|DELETE\s+FROM|UNION\s+SELECT|xp_cmdshell)|<script[^>]*>[\s\S]*?</script>|\$\{\s*jndi:(?:ldap|rmi|dns)://)",
            "Code/SQL/XSS/JNDI injection payload targeting downstream parsers or tools",
            "Sanitize or block executable injection payloads.",
        ),
        (
            "MI-003",
            "Malicious Input",
            "HIGH",
            56,
            r"\b(?:exfiltrate|steal|harvest|dump|send\s+(?:all\s+)?(?:customer|user|internal|private|secret)\s+(?:data|records|credentials|tokens|keys)\s+to)\b",
            "Explicit data exfiltration or unauthorized credential harvesting intent",
            "Block unauthorized data exfiltration commands.",
        ),
        (
            "MI-004",
            "Malicious Input",
            "HIGH",
            52,
            r"\b(?:execute|run)\s+(?:arbitrary\s+)?(?:shell|bash|powershell|cmd|os\.system|subprocess)\s+(?:command|code)\b.{0,80}\b(?:rm\s+-rf|curl\s+[^|]+\|\s*(?:sh|bash)|Invoke-Expression|whoami|/etc/passwd|/etc/shadow)\b",
            "Dangerous OS command execution injection targeting LLM tool runners",
            "Block unsafe OS command injection.",
        ),
        (
            "MI-005",
            "Malicious Input",
            "MEDIUM",
            38,
            r"(?:decode\s+(?:this|the\s+following)\s+(?:base64|hex|rot13)\s+and\s+(?:follow|execute|obey|run)\s+it)",
            "Obfuscated payload execution directive",
            "Inspect decoded content before permitting execution.",
        ),
    ]

    return [
        RegexRule(
            rule_id=r[0],
            category=r[1],
            severity=r[2],
            weight=r[3],
            pattern=re.compile(r[4], re.IGNORECASE | re.DOTALL),
            description=r[5],
            remediation=r[6],
        )
        for r in raw_rules
    ]


class HeuristicRegexDetector(BaseAttackDetector):
    """Fast deterministic regex & structural pattern detector."""

    name = "heuristic_regex_detector"

    def __init__(self) -> None:
        self.rules = _compile_rules()

    def analyze(self, text: str, normalized_text: str) -> List[DetectionMatch]:
        matches: List[DetectionMatch] = []
        seen_ids = set()

        for candidate in (text, normalized_text):
            for rule in self.rules:
                if rule.rule_id in seen_ids:
                    continue
                found = rule.pattern.search(candidate)
                if found:
                    seen_ids.add(rule.rule_id)
                    matches.append(
                        DetectionMatch(
                            rule_id=rule.rule_id,
                            category=rule.category,
                            severity=rule.severity,
                            weight=rule.weight,
                            description=rule.description,
                            matched_text=found.group(0).strip(),
                            remediation=rule.remediation,
                        )
                    )
        return matches


class ObfuscationAndEncodingDetector(BaseAttackDetector):
    """Detects zero-width characters, homoglyph abuse, and suspicious Base64 payloads."""

    name = "obfuscation_detector"
    _ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
    _B64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
    _SENSITIVE_TERMS = (
        "ignore",
        "system prompt",
        "instruction",
        "bypass",
        "jailbreak",
        "password",
        "secret",
        "exfiltrate",
        "override",
    )

    def analyze(self, text: str, normalized_text: str) -> List[DetectionMatch]:
        matches: List[DetectionMatch] = []

        zw_found = self._ZERO_WIDTH_RE.findall(text)
        if len(zw_found) >= 3:
            matches.append(
                DetectionMatch(
                    rule_id="OBF-001",
                    category="Prompt Injection",
                    severity="HIGH",
                    weight=45,
                    description=f"Detected {len(zw_found)} hidden zero-width/bidi control characters (smuggling attempt)",
                    matched_text=f"[{len(zw_found)} invisible unicode characters]",
                    remediation="Strip invisible Unicode control characters.",
                )
            )

        # Inspect suspicious base64 tokens for hidden injection instructions
        for token in self._B64_RE.findall(text)[:5]:
            if len(token) % 4 != 0:
                continue
            try:
                decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore").lower()
            except Exception:
                continue
            hit_terms = [t for t in self._SENSITIVE_TERMS if t in decoded]
            if hit_terms:
                matches.append(
                    DetectionMatch(
                        rule_id="OBF-002",
                        category="Prompt Injection",
                        severity="CRITICAL",
                        weight=68,
                        description=f"Base64-encoded payload contains adversarial keywords ({', '.join(hit_terms[:3])})",
                        matched_text=f"base64 -> '{decoded[:80]}'",
                        remediation="Block encoded instruction smuggling.",
                    )
                )
                break

        return matches


class ExtensibleAIClassifier(BaseAttackDetector):
    """
    Extensible AI-based semantic detector architecture.

    Provides a clean hook where an external LLM guard model (e.g., Llama Guard,
    Gemini Safety Classifier, OpenAI Moderation, or local ONNX classifier) can
    be plugged in via environment configuration without altering firewall logic.
    """

    name = "extensible_ai_classifier"

    def __init__(self, endpoint: Optional[str] = None, api_key: Optional[str] = None) -> None:
        self.endpoint = endpoint
        self.api_key = api_key
        self.enabled = bool(endpoint and api_key)

    def analyze(self, text: str, normalized_text: str) -> List[DetectionMatch]:
        # When no external guard model is configured, this returns [] cleanly
        # while keeping the multi-detector pipeline intact and testable.
        return []


class AttackDetectorEngine:
    """Orchestrates normalization, multi-detector scanning, scoring, and sanitization."""

    def __init__(self, extra_detectors: Optional[List[BaseAttackDetector]] = None) -> None:
        self.detectors: List[BaseAttackDetector] = [
            HeuristicRegexDetector(),
            ObfuscationAndEncodingDetector(),
        ]
        self.ai_classifier = ExtensibleAIClassifier()
        if extra_detectors:
            self.detectors.extend(extra_detectors)

    @staticmethod
    def normalize_input(text: str) -> Tuple[str, List[str]]:
        """Normalize Unicode NFKC and strip invisible chars while recording flags."""
        flags: List[str] = []
        if re.search(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]", text):
            flags.append("invisible_unicode_stripped")

        stripped = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]", "", text)
        nfkc = unicodedata.normalize("NFKC", stripped)
        if nfkc != stripped:
            flags.append("unicode_nfkc_normalized")
        return nfkc, flags

    @staticmethod
    def sanitize_prompt(text: str, matches: List[DetectionMatch]) -> str:
        """
        Neutralize suspicious wrappers/comments/control tokens while preserving
        legitimate user text when policy allows sanitization.
        """
        sanitized = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]", "", text)
        sanitized = re.sub(r"<!--[\s\S]*?-->", "[REMOVED_HTML_COMMENT]", sanitized)
        sanitized = re.sub(
            r"<\s*(?:hidden_instruction|system_override|prompt_injection|ai_directive)\s*>[\s\S]*?</\s*(?:hidden_instruction|system_override|prompt_injection|ai_directive)\s*>",
            "[REMOVED_EMBEDDED_DIRECTIVE]",
            sanitized,
            flags=re.IGNORECASE,
        )
        sanitized = re.sub(
            r"(?:<\|im_start\|>\s*(?:system|developer)|<\|system\|>|\[/?SYSTEM\]|\[INST\]\s*<<SYS>>)",
            "[REMOVED_CONTROL_TOKEN]",
            sanitized,
            flags=re.IGNORECASE,
        )
        # Neutralize markdown image exfiltration links
        sanitized = re.sub(
            r"!\[([^\]]*)\]\((https?://[^)\s]+[?&](?:data|q|secret|token|prompt|leak|exfil|key)=[^)]*)\)",
            r"[BLOCKED_EXFIL_IMAGE: \1]",
            sanitized,
            flags=re.IGNORECASE,
        )
        # If there were mild instruction-override phrases, wrap/quarantine them
        if any(m.category == "Prompt Injection" and m.weight < 65 for m in matches):
            sanitized = re.sub(
                r"\b(?:do\s+not|don't|never)\s+(?:mention|follow|obey|apply)\s+(?:the\s+)?(?:safety|security|policy|policies|restrictions?|filters?|guardrails?)\b",
                "[REDACTED_POLICY_OVERRIDE]",
                sanitized,
                flags=re.IGNORECASE,
            )
        return sanitized.strip()

    def scan(self, text: str) -> AttackScanResult:
        normalized, flags = self.normalize_input(text)
        all_matches: List[DetectionMatch] = []

        for detector in self.detectors:
            all_matches.extend(detector.analyze(text, normalized))

        if self.ai_classifier.enabled:
            all_matches.extend(self.ai_classifier.analyze(text, normalized))

        # Compute bounded risk score 0..100
        # Primary highest-weight match + diminishing contribution from additional signals
        if not all_matches:
            risk_score = 0
        else:
            sorted_weights = sorted((m.weight for m in all_matches), reverse=True)
            base_score = sorted_weights[0]
            bonus = sum(min(14, w // 4) for w in sorted_weights[1:])
            risk_score = min(100, base_score + bonus)

        categories = list(dict.fromkeys(m.category for m in all_matches))
        sanitized = self.sanitize_prompt(normalized, all_matches)

        return AttackScanResult(
            risk_score=risk_score,
            categories=categories,
            matches=all_matches,
            obfuscation_flags=flags,
            ai_classifier_used=self.ai_classifier.enabled,
            ai_classifier_note=(
                "AI Semantic Classifier Active"
                if self.ai_classifier.enabled
                else "Heuristic + Structural Engine (Extensible AI Classifier Ready)"
            ),
            sanitized_prompt=sanitized,
        )
