"""Luhn algorithm for card-number validation."""

from __future__ import annotations


def luhn_check(number: str) -> bool:
    """Return True if *number* passes the Luhn check.

    Args:
        number: Digit string (spaces and dashes already stripped by caller).
    """
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0
