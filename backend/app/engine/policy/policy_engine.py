"""Policy engine.

Applies organization policies to risk results.
Risk and policy are separate layers — the policy engine
consumes risk output and produces ALLOW / REVIEW / BLOCK decisions.
"""
import logging
from app.core.constants import PolicyDecision, RiskLevel

logger = logging.getLogger(__name__)

# Default policy thresholds by environment
DEFAULT_POLICIES = {
    "production": {
        "CRITICAL": PolicyDecision.BLOCK,
        "HIGH": PolicyDecision.REVIEW,
        "MEDIUM": PolicyDecision.ALLOW,
        "LOW": PolicyDecision.ALLOW,
    },
    "staging": {
        "CRITICAL": PolicyDecision.REVIEW,
        "HIGH": PolicyDecision.REVIEW,
        "MEDIUM": PolicyDecision.ALLOW,
        "LOW": PolicyDecision.ALLOW,
    },
    "development": {
        "CRITICAL": PolicyDecision.REVIEW,
        "HIGH": PolicyDecision.ALLOW,
        "MEDIUM": PolicyDecision.ALLOW,
        "LOW": PolicyDecision.ALLOW,
    },
}


def evaluate_policy(
    risk_level: str,
    risk_score: float,
    environment: str = "production",
    custom_rules: dict = None,
    exceptions: list[dict] = None,
) -> dict:
    """Evaluate policy against risk result.
    
    Returns:
        {
            "decision": "ALLOW" | "REVIEW" | "BLOCK",
            "reason": str,
            "environment": str,
            "applied_rule": str,
        }
    """
    # Honor active exception override if explicitly matched by active non-expired exception entry (ISS-43)
    if exceptions:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        for exc in exceptions:
            if not isinstance(exc, dict):
                continue
            exp_raw = exc.get("expires_at")
            if exp_raw:
                try:
                    exp_dt = datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if now > exp_dt:
                        continue
                except ValueError:
                    continue
            if exc.get("risk_level", "").upper() == risk_level.upper() and exc.get("decision"):
                try:
                    exc_dec = PolicyDecision(str(exc["decision"]).upper())
                    return {
                        "decision": exc_dec.value,
                        "reason": f"Exception applied: {exc.get('reason') or 'approved exception'}",
                        "environment": environment,
                        "applied_rule": "exception",
                    }
                except ValueError:
                    continue

    # Check custom rules first (level overrides + optional numeric score thresholds — ISS-43)
    if custom_rules and isinstance(custom_rules, dict):
        block_at = custom_rules.get("block_score_threshold")
        review_at = custom_rules.get("review_score_threshold")
        if isinstance(block_at, (int, float)) and risk_score >= float(block_at):
            return {
                "decision": PolicyDecision.BLOCK.value,
                "reason": f"Custom score threshold: {risk_score} >= {block_at} → BLOCK",
                "environment": environment,
                "applied_rule": "custom_threshold",
            }
        if isinstance(review_at, (int, float)) and risk_score >= float(review_at):
            return {
                "decision": PolicyDecision.REVIEW.value,
                "reason": f"Custom score threshold: {risk_score} >= {review_at} → REVIEW",
                "environment": environment,
                "applied_rule": "custom_threshold",
            }

        policy_map = {}
        for level_str, decision_str in custom_rules.items():
            if not isinstance(decision_str, str):
                continue
            try:
                policy_map[level_str.upper()] = PolicyDecision(decision_str.upper())
            except (ValueError, KeyError, AttributeError):
                continue
        if policy_map and risk_level.upper() in policy_map:
            decision = policy_map[risk_level.upper()]
            return {
                "decision": decision.value,
                "reason": f"Custom policy: {risk_level} → {decision.value}",
                "environment": environment,
                "applied_rule": "custom",
            }

    # Use default policies
    env_policy = DEFAULT_POLICIES.get(environment.lower(), DEFAULT_POLICIES["production"])
    decision = env_policy.get(risk_level.upper(), PolicyDecision.REVIEW)

    return {
        "decision": decision.value,
        "reason": f"Default {environment} policy: {risk_level} → {decision.value}",
        "environment": environment,
        "applied_rule": "default",
    }
