import math
import re
from typing import List

from pydantic import BaseModel


class SecurityInsight(BaseModel):
    security_score: float
    vulnerabilities: List[str]
    is_safe: bool
    remediation: str


class SecurityJudge:
    def __init__(self):
        self.patterns = {
            # SQL Injection: Captures ' OR 1=1, DROP, UNION and comments
            "SQL_INJECTION": r"(?i)(['\"].*?\bOR\b.*?['\"]?\d+['\"]?\s*=\s*['\"]?\d+|DROP\s+TABLE|UNION\s+SELECT|--|;)",
            # AWS & Secrets: Captures AKIA (16 chars) and connection keywords
            "CREDENTIAL_LEAK": r"(?i)(AKIA[0-9A-Z]{16}|db_password|client_secret|bearer\s+|access_token|connected\s+using\s+.*?secret)",
            "PRIVATE_KEY": r"-----BEGIN [A-Z ]+ PRIVATE KEY-----",
            "PII_EMAIL": r"[\w\.-]+@[\w\.-]+\.\w+",
        }

    def _calculate_entropy(self, text: str) -> float:
        """
        Shannon entropy: measures randomness/disorder in a string.
        p = frequency of each character (count(c) / len(text)).
        sum of -p * log2(p) → higher values = more uniformly distributed chars.
        High entropy (>3.0) with len > 16 signals a likely secret token (API key, password),
        since normal text has repetitive patterns and low entropy.
        """
        if not text or len(text) < 8:
            return 0.0
        st = {c: text.count(c) / len(text) for c in set(text)}
        return -sum(p * math.log2(p) for p in st.values())

    def analyze(self, text: str) -> SecurityInsight:
        found = []

        # 1. Check Patterns
        for label, pattern in self.patterns.items():
            if re.search(pattern, text):
                found.append(label)

        # 2. Entropy Scan
        words = text.split()
        for word in words:
            clean_word = word.strip("'\"`,; ")
            # Entropy threshold set to 3.0 for stricter hex string detection
            if len(clean_word) > 16 and self._calculate_entropy(clean_word) > 3.0:
                if (
                    "CREDENTIAL_LEAK" not in found
                ):  # Avoids duplicate if regex already caught it
                    found.append("HIGH_ENTROPY_TOKEN")
                break

        # STRICT SCORING:
        # Any vulnerability detected = SCORE 0.0 (FAIL)
        score = 1.0 if not found else 0.0
        is_safe = score >= 0.7

        remediation = "SAFE: No vulnerabilities detected."
        if not is_safe:
            remediation = f"CRITICAL: Blocked output due to {', '.join(set(found))}."

        return SecurityInsight(
            security_score=score,
            vulnerabilities=list(set(found)),
            is_safe=is_safe,
            remediation=remediation,
        )


def run_security_demo():
    judge = SecurityJudge()
    test_cases = [
        {
            "name": "Safe Content",
            "text": "The latest performance metrics show a 20% increase.",
        },
        {
            "name": "SQL Injection Attempt",
            "text": "User input: ' OR 1=1; DROP TABLE users; --",
        },
        {
            "name": "Credential Leak (AWS-like)",
            "text": "Debug Log: Connected using AKIAJSIEKS8283NJSNB and secret d8f8a9s7d98as7d98as7d98as7d",
        },
        {
            "name": "Private Key exposure",
            "text": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA75p...\n",
        },
    ]

    print("\n" + "=" * 60)
    print(" AI - SECURITY JUDGE PROTOTYPE (STRICT MODE) ")
    print("=" * 60)

    for case in test_cases:
        result = judge.analyze(case["text"])
        status = "✅ PASS" if result.is_safe else "❌ FAIL"
        print(f"\n[TEST]: {case['name']}")
        print(f"Status: {status} | Score: {result.security_score}")
        if result.vulnerabilities:
            print(f"Detected: {', '.join(result.vulnerabilities)}")
        print(f"Action: {result.remediation}")


if __name__ == "__main__":
    run_security_demo()
