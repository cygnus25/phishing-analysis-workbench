from .parser import analyze_bytes, InputError
from .rules import evaluate

def analyze(data, source="upload"):
    result = analyze_bytes(data, source)
    result.update(evaluate(result))
    return result

__all__ = ["analyze", "InputError"]
