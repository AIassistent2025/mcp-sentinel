"""Rate limiter — prevents tool call flooding."""

import time

from src.config import RATE_LIMIT_WINDOW, RATE_LIMIT_MAX_CALLS


class RateLimiter:
    """Sliding window rate limiter for tool calls."""

    def __init__(self, window: int = RATE_LIMIT_WINDOW, max_calls: int = RATE_LIMIT_MAX_CALLS):
        self.window = window
        self.max_calls = max_calls
        self.calls: list[float] = []

    def check(self) -> dict:
        """Check if the current call is within rate limits.

        Returns: {"allowed": bool, "current": int, "limit": int, "reset_in": float}
        """
        now = time.time()
        # Remove expired entries
        self.calls = [t for t in self.calls if now - t < self.window]

        allowed = len(self.calls) < self.max_calls
        reset_in = round(self.window - (now - self.calls[0]), 1) if self.calls else 0

        return {
            "allowed": allowed,
            "current": len(self.calls),
            "limit": self.max_calls,
            "reset_in": max(0, reset_in),
        }

    def record(self) -> None:
        """Record a tool call."""
        self.calls.append(time.time())

    def reset(self) -> None:
        """Reset the rate limiter."""
        self.calls.clear()
