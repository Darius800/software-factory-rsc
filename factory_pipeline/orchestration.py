"""Bound follow-up waves to durable governance state."""

MAX_WAVES = 3
FOLLOW_UP_STATES = frozenset(("REWORK_REQUIRED", "SECURITY_VERIFIED"))
RESOLVED_STATES = frozenset(("GO", "BLOCKED", "CANCELLED"))


def continue_waves(state: str, completed_wave: int) -> bool:
    if type(completed_wave) is not int or not 1 <= completed_wave <= MAX_WAVES:
        raise ValueError("completed wave is outside the configured attempt budget")
    return completed_wave < MAX_WAVES and state in FOLLOW_UP_STATES


def resolved(state: str) -> bool:
    return state in RESOLVED_STATES
