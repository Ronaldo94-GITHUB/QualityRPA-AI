# Quality review process — BPMN design specification

Start: synthetic occurrence received.
Service task: call protected quality agent.
User task: authorized reviewer evaluates evidence and advisory result.
Exclusive gateway: approved, rejected, expired or failed.
Approved: forward for separately authorized treatment; never execute industrial actions automatically.
Rejected, expired or failed: stop and record outcome.
End: review completed or stopped.

This is a process design, not an executable BPMN engine. Runtime approval requires authenticated reviewer identity, durable state, audit history, expiry and replay protection. No approval endpoint is enabled yet.
