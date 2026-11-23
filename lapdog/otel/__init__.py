"""Shared OTel-to-LLMObs conversion for local and self-hosted Lapdog."""

from .converter import ConversionResult
from .converter import OTLPConverter


__all__ = ["ConversionResult", "OTLPConverter"]
