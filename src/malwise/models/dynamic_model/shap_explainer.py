"""
shap_explainer.py  —  Malwise Dynamic SHAP Explainer (compatibility wrapper)
=============================================================================
Thin wrapper around DynamicRuntimeShap that provides a consistent
interface for any code that imports from this module directly.

For new code, import DynamicRuntimeShap from dynamic_runtime_shap.py.
This file exists so existing imports in final_pipeline.py and
api_server.py continue to work without changes.
"""

from dynamic_runtime_shap import DynamicRuntimeShap, FEATURE_REASONS

# Re-export for backward compatibility
__all__ = ["DynamicRuntimeShap", "FEATURE_REASONS", "get_explainer"]

# Module-level singleton — instantiated on first call
_explainer_instance = None


def get_explainer() -> DynamicRuntimeShap:
    """
    Return the module-level DynamicRuntimeShap singleton.
    Instantiates on first call, reuses on subsequent calls.
    """
    global _explainer_instance
    if _explainer_instance is None:
        _explainer_instance = DynamicRuntimeShap()
    return _explainer_instance