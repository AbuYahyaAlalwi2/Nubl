from typing import Protocol

from core.integrations.models import INTEGRATION_CATEGORIES, IntegrationDefinition


class IntegrationConnector(Protocol):
    integration_id: str

    def definition(self) -> IntegrationDefinition: ...

    def test_connection(self, account, secret): ...

    def available_programs(self, account, secret): ...

    def sync_programs(
        self, account, secret, *, previous_programs=None, selected_program_id=None
    ): ...


class IntegrationRegistry:
    def __init__(self):
        self._definitions = {}
        self._connectors = {}

    def register(self, definition):
        if not isinstance(definition, IntegrationDefinition):
            raise TypeError("Integration definition is invalid.")
        if definition.integration_id in self._definitions:
            raise ValueError("Integration is already registered.")
        if definition.category not in INTEGRATION_CATEGORIES:
            raise ValueError("Integration category is invalid.")
        self._definitions[definition.integration_id] = definition

    def register_connector(self, connector):
        if not isinstance(getattr(connector, "integration_id", None), str):
            raise TypeError("Integration connector is invalid.")
        if any(
            not callable(getattr(connector, method, None))
            for method in ("test_connection", "available_programs", "sync_programs")
        ):
            raise TypeError("Integration connector is incomplete.")
        self.register(connector.definition())
        self._connectors[connector.integration_id] = connector

    def get(self, integration_id):
        try:
            return self._definitions[integration_id]
        except KeyError:
            raise KeyError("Integration is not registered.") from None

    def connector(self, integration_id):
        try:
            return self._connectors[integration_id]
        except KeyError:
            raise KeyError("Integration connector is not registered.") from None

    def definitions(self, category=None):
        values = tuple(self._definitions.values())
        if category is None:
            return values
        return tuple(item for item in values if item.category == category)
