"""The OWASP categories the review covers, by id and name only (OWASP's descriptions are CC BY-SA and are not copied).

Checked 2026-11-14: the Web and LLM lists on OWASP's own pages (top10.owasp.org/2025, genai.owasp.org/llm-top-10/);
the Agentic list from several sources that agree (OWASP's PDF could not be read as text).
"""

WEB = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
LLM = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}
AGENTIC = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}
LISTS = {"OWASP Top 10:2025 (web)": WEB, "OWASP Top 10 for LLM Applications 2025": LLM, "OWASP Top 10 for Agentic Applications 2026": AGENTIC}
ALL = {**WEB, **LLM, **AGENTIC}
STATUSES = ("found", "checked", "not_applicable", "not_reviewed")


def table() -> str:
    """The categories as text for the prompt: one id and name per line."""
    lines = []
    for title, items in LISTS.items():
        lines.append(f"{title}:")
        lines += [f"  {k} {v}" for k, v in items.items()]
    return "\n".join(lines)
