"""Compatibility import path for the existing provider gateway."""

from ai_gateway import AIGateway, GatewayResponse
from core.model_router import ModelRoute, ModelRouter, ProviderConfig

__all__ = [
    "AIGateway",
    "GatewayResponse",
    "ModelRoute",
    "ModelRouter",
    "ProviderConfig",
]
