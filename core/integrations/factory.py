from core.integrations.bugcrowd import BugcrowdConnector
from core.integrations.hackerone import HackerOneConnector
from core.integrations.intigriti import IntigritiConnector
from core.integrations.service import IntegrationService
from core.integrations.yeswehack import YesWeHackConnector


def create_integration_services(database):
    connectors = (
        HackerOneConnector(),
        BugcrowdConnector(),
        YesWeHackConnector(),
        IntigritiConnector(),
    )
    return {
        connector.integration_id: IntegrationService(
            database,
            connector=connector,
        )
        for connector in connectors
    }
