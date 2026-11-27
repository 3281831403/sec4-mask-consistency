"""Public API for the masking consistency exercise."""

from .apply import (
    check_collision,
    check_deterministic,
    check_shape,
    derive_mask_key,
    mask_batch,
    mask_value,
    recompute_table,
    validate_policy,
)

__all__ = [
    "derive_mask_key",
    "mask_value",
    "check_deterministic",
    "check_collision",
    "check_shape",
    "recompute_table",
    "validate_policy",
    "mask_batch",
]