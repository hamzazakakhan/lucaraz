"""False Positive Filter — heuristic + LLM-based filtering"""

from openai import OpenAI
from utils.llm import extract_json

FP_PROMPT = """Is this vulnerability finding a FALSE POSITIVE?

Type: {bug_type}
Location: {location}
Description: {description}
PoC validated: {poc_validated}
Sanitizer hit: {sanitizer}

Common FP patterns: dead code, impossible preconditions, intentional behavior, test code, no PoC validation.
Respond JSON: {{"is_false_positive": true/false, "confidence": <0-100>, "reason": "<explanation>"}}"""


class FalsePositiveFilter:
    def __init__(self, model_config: dict, include_unvalidated: bool = True):
        self.client = OpenAI(base_url=model_config["api_base"], api_key="not-needed")
        self.model = model_config["model_name"]
        self.timeout = model_config["timeout"]
        # When True, findings without a validated PoC are kept as candidates
        # (for a downstream model to validate) instead of being dropped here.
        self.include_unvalidated = include_unvalidated

    def is_fp(self, finding: dict) -> bool:
        validation = finding.get("validation", {})
        validated = validation.get("success", False) or validation.get("crashed")
        # Heuristic: no validated PoC.
        if not validated:
            # Stage-1 mode: keep as a candidate for a downstream model to triage.
            if self.include_unvalidated:
                return False
            return True
        # LLM check for ambiguous validated cases.
        prompt = FP_PROMPT.format(
            bug_type=finding.get("bug_type", "unknown"),
            location=finding.get("location", "unknown"),
            description=finding.get("description", "")[:500],
            poc_validated=validation.get("success", False),
            sanitizer=bool(validation.get("sanitizer")),
        )
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=256, temperature=0.1, timeout=self.timeout,
            )
            result = extract_json(response.choices[0].message.content)
            return result.get("is_false_positive", False) and result.get("confidence", 0) > 70
        except Exception:
            return False
