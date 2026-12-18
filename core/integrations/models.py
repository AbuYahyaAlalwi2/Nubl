from dataclasses import dataclass, field

INTEGRATION_CATEGORIES = (
    "Bug Bounty Platforms",
    "Code & Repositories",
    "Asset Intelligence",
    "AI Providers",
    "Notifications",
)
BUG_BOUNTY_INTEGRATION_IDS = ("hackerone", "bugcrowd", "yeswehack", "intigriti")


@dataclass(frozen=True)
class IntegrationDefinition:
    integration_id: str
    name: str
    category: str
    description: str
    capabilities: tuple = ()
    permissions: tuple = ()
    logo_text: str = ""
    authentication: str = ""
    limitations: tuple = ()


@dataclass
class ImportedProgram:
    integration_id: str
    external_program_id: str
    source_record_id: str
    handle: str
    name: str
    program_url: str
    policy: str = ""
    in_scope_assets: list = field(default_factory=list)
    out_of_scope_assets: list = field(default_factory=list)
    scope_exclusions: list = field(default_factory=list)
    unsupported_assets: list = field(default_factory=list)
    unknown_scope_assets: list = field(default_factory=list)
    unclassified_assets: list = field(default_factory=list)
    scope_coverage: dict = field(default_factory=dict)
    scope_type: str = "unknown"
    restrictions: list = field(default_factory=list)
    rewards: dict = field(default_factory=dict)
    platform_metadata: dict = field(default_factory=dict)
    last_synced_at: str = ""
    data_provenance: dict = field(default_factory=dict)
    access_status: str = "available"
    scope_status: str = "available"

    def as_dict(self):
        return {
            "platform": self.integration_id,
            "external_program_id": self.external_program_id,
            "source_record_id": self.source_record_id,
            "program_name": self.name,
            "program_url": self.program_url,
            "handle": self.handle,
            "policy": self.policy,
            "in_scope_assets": self.in_scope_assets,
            "out_of_scope_assets": self.out_of_scope_assets,
            "scope_exclusions": self.scope_exclusions,
            "unsupported_assets": self.unsupported_assets,
            "unknown_scope_assets": self.unknown_scope_assets,
            "unclassified_assets": self.unclassified_assets,
            "scope_coverage": self.scope_coverage,
            "scope_type": self.scope_type,
            "restrictions": self.restrictions,
            "reward_information": self.rewards,
            "platform_metadata": self.platform_metadata,
            "last_synced_at": self.last_synced_at,
            "data_provenance": self.data_provenance,
            "access_status": self.access_status,
            "scope_status": self.scope_status,
        }
