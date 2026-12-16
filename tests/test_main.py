import pytest
from src.rules import DetectionRule, AuditEvent

def test_pod_exec_rule():
    weights = {"pod_exec": 10}
    mock_event = AuditEvent(
        verb="create",
        stage="ResponseComplete",
        user={"username": "admin"},
        sourceIPs=["1.2.3.4"],
        objectRef={"resource": "pods", "subresource": "exec", "namespace": "default"}
    )
    score, reasons = DetectionRule.evaluate(mock_event, weights)
    assert score == 10
    assert "Interactive pod shell execution detected" in reasons

def test_anonymous_access():
    weights = {"anonymous_access": 15}
    mock_event = AuditEvent(
        verb="get",
        stage="ResponseComplete",
        user={"username": "system:anonymous"},
        sourceIPs=["9.9.9.9"],
        objectRef={"resource": "services"}
    )
    score, reasons = DetectionRule.evaluate(mock_event, weights)
    assert score == 15
    assert "Anonymous user request" in reasons