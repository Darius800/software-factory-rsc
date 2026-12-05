"""Bound follow-up waves to durable governance state."""

MAX_WAVES = 3
FOLLOW_UP_STATES = frozenset(("REWORK_REQUIRED", "SECURITY_VERIFIED"))
# FAST reviews right after GREEN, so a deferred Codex review leaves GREEN_VERIFIED.
FAST_FOLLOW_UP_STATES = FOLLOW_UP_STATES | {"GREEN_VERIFIED"}
RESOLVED_STATES = frozenset(("GO", "READY_FOR_MERGE", "BLOCKED", "CANCELLED"))


def continue_waves(state: str, completed_wave: int, max_waves: int = MAX_WAVES, profile: str = "strict") -> bool:
    """Whether another wave may start; an execution profile may only lower the limit."""
    if type(max_waves) is not int or not 1 <= max_waves <= MAX_WAVES:
        raise ValueError("invalid wave limit")
    if type(completed_wave) is not int or not 1 <= completed_wave <= MAX_WAVES:
        raise ValueError("completed wave is outside the configured attempt budget")
    follow_up = FAST_FOLLOW_UP_STATES if profile == "fast" else FOLLOW_UP_STATES
    return completed_wave < max_waves and state in follow_up


def resolved(state: str) -> bool:
    return state in RESOLVED_STATES
