"""Response playbooks, one module per ATT&CK or ATLAS tactic.

Every callable named in a detection's ``metadata.response.soar_entrypoint`` resolves to a
function in this package. CI enforces that resolution, so a rule cannot reference a
handler that does not exist.
"""

from soar.playbooks import (
    reconnaissance, resource_development, initial_access, execution, persistence,
    privilege_escalation, stealth, defense_impairment, credential_access, discovery,
    lateral_movement, collection, command_and_control, exfiltration, impact, cloud,
    ai_reconnaissance, ai_resource_development, ai_initial_access, ai_model_access,
    ai_execution, ai_persistence, ai_privilege_escalation, ai_defense_evasion,
    ai_credential_access, ai_discovery, ai_collection, ai_staging, ai_exfiltration,
    ai_impact, ai_supply_chain,
)

__all__ = [
    "reconnaissance", "resource_development", "initial_access", "execution",
    "persistence", "privilege_escalation", "stealth", "defense_impairment",
    "credential_access", "discovery", "lateral_movement", "collection",
    "command_and_control", "exfiltration", "impact", "cloud",
    "ai_reconnaissance", "ai_resource_development", "ai_initial_access",
    "ai_model_access", "ai_execution", "ai_persistence", "ai_privilege_escalation",
    "ai_defense_evasion", "ai_credential_access", "ai_discovery", "ai_collection",
    "ai_staging", "ai_exfiltration", "ai_impact", "ai_supply_chain",
]
