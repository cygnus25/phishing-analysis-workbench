"""Offline, explainable email triage workbench."""
__version__ = "1.0.0"
from .core import analyze, InputError

__all__ = ["analyze", "InputError", "__version__"]
