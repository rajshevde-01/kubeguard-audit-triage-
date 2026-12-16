from pydantic import BaseModel
from typing import List, Optional

class AuditEvent(BaseModel):
    verb: str
    stage: str
    user: dict
    sourceIPs: List[str]
    objectRef: Optional[dict] = None
    responseStatus: Optional[dict] = None

class DetectionRule:
    @staticmethod
    def evaluate(event: AuditEvent, weights: dict) -> tuple:
        score = 0
        reasons = []
        
        # Rule 1: Pod Exec Detection
        if event.verb == "create" and event.objectRef and event.objectRef.get("subresource") == "exec":
            score += weights.get("pod_exec", 10)
            reasons.append("Interactive pod shell execution detected")

        # Rule 2: Secret Access
        if event.verb == "get" and event.objectRef and event.objectRef.get("resource") == "secrets":
            score += weights.get("secret_access", 8)
            reasons.append("Direct secret retrieval")

        # Rule 3: Anonymous Access
        if event.user.get("username") == "system:anonymous":
            score += weights.get("anonymous_access", 15)
            reasons.append("Anonymous user request")

        # Rule 4: RBAC Modification
        if event.verb in ["create", "patch", "update"] and event.objectRef and "rolebinding" in event.objectRef.get("resource", ""):
            score += weights.get("rbac_change", 12)
            reasons.append("RBAC policy modification")

        return score, reasons