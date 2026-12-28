import re
import threading
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class Signature:
    name: str
    pattern: str
    severity: str
    description: str


class SignatureMatcher:
    """Match packet payloads against an instance-local set of signatures."""

    SIGNATURES = [
        Signature(
            "SQL Injection",
            r"(?i)(UNION\s+SELECT|SELECT\s+.*\s+FROM|'\s*OR\s+'1'='1|OR\s+1=1--)",
            "CRITICAL",
            "SQL injection attempt detected in payload",
        ),
        Signature(
            "Cross-Site Scripting",
            r"(?i)(<script[^>]*>|javascript:\s*|onerror\s*=|onload\s*=)",
            "CRITICAL",
            "XSS attack pattern detected",
        ),
        Signature(
            "Unix Reverse Shell",
            r"(?i)(/bin/bash\s+-i|/bin/sh\s+-i|nc\s+-e\s+/bin|bash\s+-i\s*>&)",
            "HIGH",
            "Unix reverse shell command detected",
        ),
        Signature(
            "Windows Command Injection",
            r"(?i)(cmd\.exe|powershell\s+-[eE]n[cC]|powershell\s+-[eE][xX])",
            "HIGH",
            "Windows command injection attempt",
        ),
        Signature(
            "Suspicious User Agent",
            r"(?i)(curl|wget|python-requests|nikto|sqlmap|nmap)",
            "LOW",
            "Potentially suspicious user agent",
        ),
        Signature(
            "Path Traversal",
            r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)",
            "HIGH",
            "Directory traversal attempt",
        ),
        Signature(
            "Command Injection",
            r"(?i)(;\s*(cat|ls|id|whoami|uname)|&&\s*(cat|ls|id|whoami))",
            "HIGH",
            "Command injection pattern detected",
        ),
        Signature(
            "Data Exfiltration Pattern",
            r"(?i)(password|passwd|shadow|\.pem|\.key|secret|token).*(\b[A-Za-z0-9+/]{40,}=*)",
            "MEDIUM",
            "Possible data exfiltration",
        ),
    ]
    MAX_PATTERN_LENGTH = 2000

    def __init__(self, signatures: Optional[List[Signature]] = None):
        self._lock = threading.RLock()
        source = self.SIGNATURES if signatures is None else signatures
        self.signatures = list(source)
        self.compiled = []
        for signature in self.signatures:
            self.compiled.append((signature, self._compile(signature.pattern)))

    @classmethod
    def _compile(cls, pattern: str):
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("Signature pattern must be a non-empty string")
        if len(pattern) > cls.MAX_PATTERN_LENGTH:
            raise ValueError("Signature pattern is too long")
        try:
            return re.compile(pattern)
        except re.error as exc:
            raise ValueError("Invalid signature regular expression: %s" % exc) from exc

    def match_spans(self, payload: str) -> List[Tuple[Signature, Any]]:
        """Return signatures and their match objects for a payload."""
        if isinstance(payload, bytes):
            payload = payload.decode("utf-8", errors="ignore")
        if not isinstance(payload, str):
            raise TypeError("Payload must be text or bytes")
        if not payload:
            return []
        with self._lock:
            compiled = tuple(self.compiled)
        matches = []
        for signature, pattern in compiled:
            match = pattern.search(payload)
            if match is not None:
                matches.append((signature, match))
        return matches

    def match(self, payload: str) -> List[Tuple[str, str, str]]:
        matches = []
        for signature, match in self.match_spans(payload):
            if match is not None:
                matches.append(
                    (signature.name, signature.severity, signature.description)
                )
        return matches

    def add_signature(
        self, name: str, pattern: str, severity: str, description: str = ""
    ) -> Signature:
        """Validate and atomically add a signature to this matcher only."""
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Signature name must be a non-empty string")
        if not isinstance(description, str):
            raise ValueError("Signature description must be a string")
        if not isinstance(severity, str):
            raise ValueError("Signature severity must be a string")
        normalized_severity = severity.upper()
        if normalized_severity not in SEVERITIES:
            raise ValueError("Unknown signature severity: %s" % severity)
        compiled = self._compile(pattern)
        signature = Signature(
            name.strip(), pattern, normalized_severity, description.strip()
        )
        with self._lock:
            self.signatures.append(signature)
            self.compiled.append((signature, compiled))
        return signature

    def snapshot(self) -> List[Signature]:
        with self._lock:
            return list(self.signatures)
