"""Correlate Alerts into Incidents via an entity-overlap graph."""

from __future__ import annotations

import networkx as nx

from soc.models import Alert, Incident


def correlate_alerts(
    alerts: list[Alert],
    window_seconds: int = 3600,
) -> list[Incident]:
    """Group alerts sharing entities within window_seconds into Incidents."""
    if not alerts:
        return []

    ordered = sorted(alerts, key=lambda a: (a.ts, a.id))
    graph = nx.Graph()
    alert_by_id: dict[str, Alert] = {}
    entity_sets: dict[str, set[str]] = {}

    for alert in ordered:
        graph.add_node(alert.id)
        alert_by_id[alert.id] = alert
        entity_sets[alert.id] = set(alert.entities)

    for i, a_i in enumerate(ordered):
        ents_i = entity_sets[a_i.id]
        if not ents_i:
            continue
        for j in range(i + 1, len(ordered)):
            a_j = ordered[j]
            if (a_j.ts - a_i.ts).total_seconds() > window_seconds:
                break
            if ents_i & entity_sets[a_j.id]:
                graph.add_edge(a_i.id, a_j.id)

    components: list[list[Alert]] = []
    for comp_ids in nx.connected_components(graph):
        comp_alerts = sorted((alert_by_id[aid] for aid in comp_ids), key=lambda a: (a.ts, a.id))
        components.append(comp_alerts)

    components.sort(key=lambda comp: (comp[0].ts, comp[0].id))

    incidents: list[Incident] = []
    for idx, comp_alerts in enumerate(components, start=1):
        entities = sorted({ent for a in comp_alerts for ent in a.entities})
        incidents.append(
            Incident(
                id=f"inc-{idx:04d}",
                alert_ids=[a.id for a in comp_alerts],
                entities=entities,
                first_ts=comp_alerts[0].ts,
                last_ts=comp_alerts[-1].ts,
                status="open",
            )
        )
    return incidents

