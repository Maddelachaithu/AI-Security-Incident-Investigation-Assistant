"""Deterministic, explainable risk assessment for correlated incidents.

Scoring formula (capped at 100):
* Base incident severity: low +10, medium +25, high +40, critical +55.
* Average underlying alert confidence: 0 to +10.
* More than one correlated alert: +5 each, capped at +10.
* Event evidence volume: +2 per three unique events, capped at +6.
* Observed behaviors: SSH success after failures +18; privileged activity +18;
  suspicious PowerShell +15; account creation +15; reconnaissance +15;
  repeated suspicious outbound connections +10 (one connection +6).

Confidence is not risk. It is 80% of average alert confidence plus 20% of
evidence coverage (five or more unique events equals full coverage).
"""

from statistics import mean
from typing import Iterable

from investigation.models import RiskAssessment, SecurityIncident
from models.alert import DetectionAlert


BASE_SEVERITY_SCORE = {"low": 10, "medium": 25, "high": 40, "critical": 55}
PRIORITY_BY_LEVEL = {"critical": "Immediate", "high": "High", "medium": "Normal", "low": "Low"}


class IncidentRiskAssessor:
    """Calculate repeatable risk results from incident evidence and alerts."""

    def assess(
        self,
        incidents: Iterable[SecurityIncident],
        alerts: Iterable[DetectionAlert],
    ) -> list[RiskAssessment]:
        """Return one risk assessment for every supplied incident."""
        alert_by_id = {alert.alert_id: alert for alert in alerts}
        return [self.assess_incident(incident, alert_by_id) for incident in incidents]

    def assess_incident(
        self,
        incident: SecurityIncident,
        alert_by_id: dict[str, DetectionAlert],
    ) -> RiskAssessment:
        """Score an incident using only its own linked alerts and events."""
        linked_alerts = [alert_by_id[alert_id] for alert_id in incident.alert_ids if alert_id in alert_by_id]
        rule_ids = {alert.rule_id for alert in linked_alerts}
        factors: list[str] = []
        score = self._add_factor(factors, f"Base {incident.severity} incident severity", BASE_SEVERITY_SCORE[incident.severity])

        average_alert_confidence = mean(alert.confidence for alert in linked_alerts) if linked_alerts else incident.confidence
        confidence_points = round(average_alert_confidence * 10)
        score += self._add_factor(factors, "Detection confidence", confidence_points)

        alert_correlation_points = min(max(len(linked_alerts) - 1, 0) * 5, 10)
        if alert_correlation_points:
            score += self._add_factor(factors, "Multiple correlated alerts", alert_correlation_points)

        evidence_points = min((len(incident.event_ids) // 3) * 2, 6)
        if evidence_points:
            score += self._add_factor(factors, "Multiple independent event records", evidence_points)

        if "DET-SSH-001" in rule_ids:
            score += self._add_factor(factors, "Successful SSH login after repeated failures", 18)
        if "DET-PRIV-001" in rule_ids:
            score += self._add_factor(factors, "Privileged activity after suspicious authentication", 18)
        if "DET-PS-001" in rule_ids:
            score += self._add_factor(factors, "Suspicious PowerShell execution", 15)
        if "DET-ACCOUNT-001" in rule_ids:
            score += self._add_factor(factors, "New account creation after suspicious activity", 15)
        if "DET-NET-RECON-001" in rule_ids:
            score += self._add_factor(factors, "Port-scanning-like reconnaissance", 15)
        if "DET-NET-OUTBOUND-001" in rule_ids:
            outbound_points = 10 if len(incident.event_ids) > 1 else 6
            label = "Repeated suspicious outbound connections" if outbound_points == 10 else "Suspicious outbound connection"
            score += self._add_factor(factors, label, outbound_points)

        score = min(score, 100)
        confidence = self._confidence(average_alert_confidence, len(incident.event_ids))
        risk_level = self._risk_level(score)
        return RiskAssessment(
            incident_id=incident.incident_id,
            risk_score=score,
            risk_level=risk_level,
            confidence=confidence,
            contributing_factors=factors,
            explanation=self._explanation(incident, risk_level, factors, confidence),
            recommended_priority=PRIORITY_BY_LEVEL[risk_level],
        )

    @staticmethod
    def _add_factor(factors: list[str], description: str, points: int) -> int:
        """Record a scored factor and return its points for additive scoring."""
        factors.append(f"{description}: +{points}")
        return points

    @staticmethod
    def _confidence(average_alert_confidence: float, event_count: int) -> int:
        """Combine alert confidence with the amount of retained event evidence."""
        evidence_coverage = min(event_count / 5, 1.0)
        return round((average_alert_confidence * 0.8 + evidence_coverage * 0.2) * 100)

    @staticmethod
    def _risk_level(score: int) -> str:
        """Map the documented 0–100 score bands to a risk level."""
        if score >= 75:
            return "critical"
        if score >= 50:
            return "high"
        if score >= 25:
            return "medium"
        return "low"

    @staticmethod
    def _explanation(
        incident: SecurityIncident,
        risk_level: str,
        factors: list[str],
        confidence: int,
    ) -> str:
        behavior_factors = [factor.split(": +", 1)[0].lower() for factor in factors[1:]]
        evidence_phrase = "; ".join(behavior_factors) if behavior_factors else "limited supporting evidence"
        return (
            f"This incident is rated {risk_level.upper()} based on {evidence_phrase}. "
            f"The assessment is derived from the retained log evidence for '{incident.title}' and has {confidence}% confidence."
        )
