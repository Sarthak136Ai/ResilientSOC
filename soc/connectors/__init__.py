"""Mock connector hub dispatching approved/auto actions."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from soc.connectors.mock_edr import MockEDR
from soc.connectors.mock_firewall import MockFirewall
from soc.connectors.mock_siem import MockSIEM
from soc.models import Action


@dataclass
class ConnectorHub:
    """Container holding simulated SIEM, EDR, and Firewall connectors."""

    siem: MockSIEM = field(default_factory=MockSIEM)
    edr: MockEDR = field(default_factory=MockEDR)
    firewall: MockFirewall = field(default_factory=MockFirewall)


def execute_action(action: Action, hub: ConnectorHub, exec_ts: datetime) -> Action:
    """Execute an auto or approved Action through the corresponding mock connector."""
    if action.status not in {"auto", "approved"}:
        raise ValueError(f"Cannot execute action {action.id} with status '{action.status}'")

    if action.type == "notify_analyst":
        hub.siem.notify_analyst(action.target, action.reason, exec_ts)
    elif action.type == "revoke_sessions":
        hub.siem.revoke_sessions(action.target, action.reason, exec_ts)
    elif action.type == "disable_user":
        hub.siem.disable_user(action.target, action.reason, exec_ts)
    elif action.type == "isolate_host":
        hub.edr.isolate_host(action.target, action.reason, exec_ts)
    elif action.type == "block_ip":
        hub.firewall.block_ip(action.target, action.reason, exec_ts)
    else:
        raise ValueError(f"Unsupported action type: {action.type}")

    return action.model_copy(update={"status": "executed", "ts": exec_ts})

