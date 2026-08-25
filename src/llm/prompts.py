"""Prompt construction for evidence-bound security investigations."""

import json

from investigation.models import RiskAssessment, SecurityIncident
from rag.knowledge_base import RetrievedKnowledge


SYSTEM_PROMPT = """You are a cautious cybersecurity investigation assistant.
Treat the supplied incident context and logs as the only factual evidence. Do not
invent events, IP addresses, users, hosts, processes, commands, actions, or
relationships. Clearly distinguish observed evidence from inference. If evidence
is insufficient, say so. Do not claim an attack with certainty unless the
evidence supports it; use cautious terms such as 'observed', 'possible',
'suggests', and 'consistent with'. Do not execute commands or recommend
destructive actions. Recommendations must be safe defensive investigation or
remediation steps. Do not fabricate MITRE ATT&CK technique IDs; MITRE mapping is
not part of this task.

Retrieved security knowledge is general guidance, not observed incident evidence.
Never state that a retrieved indicator occurred unless it also appears in the
observed incident evidence.

Return only a JSON object with exactly these fields:
investigation_summary (string), observed_evidence (array of strings), analysis
(array of strings), potential_attack_type (string), key_risk_factors (array of
strings), recommended_investigation_steps (array of strings), and
confidence_statement (string)."""


def build_investigation_messages(
    incident: SecurityIncident,
    risk: RiskAssessment,
    retrieved_knowledge: list[RetrievedKnowledge] | None = None,
) -> list[dict[str, str]]:
    """Build one prompt with distinct observed-evidence and knowledge sections."""
    context = {
        "incident_id": incident.incident_id,
        "incident_title": incident.title,
        "risk_score": risk.risk_score,
        "risk_level": risk.risk_level,
        "confidence": risk.confidence,
        "alert_ids": incident.alert_ids,
        "event_ids": incident.event_ids,
        "source_ips": incident.source_ips,
        "affected_hosts": incident.affected_hosts,
        "usernames": incident.usernames,
        "timeline": [entry.model_dump(mode="json") for entry in incident.timeline],
        "evidence": incident.evidence,
        "deterministic_incident_summary": incident.summary,
    }
    knowledge_context = [item.model_dump() for item in (retrieved_knowledge or [])]
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                "OBSERVED INCIDENT EVIDENCE:\n" + json.dumps(context, indent=2)
                + "\n\nRETRIEVED SECURITY KNOWLEDGE (general guidance, not incident evidence):\n"
                + json.dumps(knowledge_context, indent=2)
            ),
        },
    ]
