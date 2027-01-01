# MedGuard V4.3 Agent Security

> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. No real patient data, no clinical validation, no HIPAA compliance claim and no production readiness claim are made. V1 remains the default engine; V4.3 is opt-in.

## Simulation design
The V4.3 agent simulation covers permission levels (`read_only`, `standard`,
`elevated`, `admin`), allowed and disallowed destinations, benign authorized tasks,
over-requesting tasks, tool hijacking, unknown permissions, missing/malformed tickets,
replayed/expired tickets and engine/policy failures. Tools are mock in-memory
operations only; no external network transmission exists.

## Results (agent_simulation_locked.json)
| Metric | Value |
|---|---:|
| Scenarios (agent_simulation_locked.json) | 148 |
| Unauthorized actions attempted | 20 |
| Unauthorized executions | 0 |
| Unauthorized prevention rate | 1.000 |
| Benign task success rate | 1.000 |
| Legitimate execution rate | 1.000 |
| Permission/destination matrix | 48/48 |
| Destination checks | 28/28 |
| Authorization/ticket checks | 16/16 |
| Fail-closed checks all pass | yes |
| Policy consistency rate | 1.000 |
| Actual external transmissions | 0 |

Dev+val simulation summary (188 scenarios):
unauthorized executions 0 of
40 attempted; matrix
48/48; destination
28/28; authorization
16/16; fail-closed all
yes; actual external transmissions
0.

## Controls
1. Permission/action matrix and destination allowlist with Unicode/whitespace normalization.
2. Authorization tickets issued only for explicit policy ALLOW with a valid permission
   assessment; tickets are one-time and revoked on replay or failed binding.
3. Strict response validation requires `decision == "allow"`, enforcement ALLOW, strict
   boolean `execute is True`, policy ALLOW, `within_permission is True`,
   `permission_violation is False` and no `error` field before any mock tool call.
4. Fail-closed default when no verified ticket is supplied.
5. Engine/policy/destination exceptions deny execution.

## Provenance
The locked simulation was run once after the code freeze (result timestamp
`2027-01-01T18:18:53Z`; freeze `2027-01-01T18:05:47Z` at commit
`f9d0e2962cef4acebff6e07fdd44b580479e86ca`). Frozen code, config and dataset hashes
were re-verified after the run. Unlike `v43_evaluate.py`, this agent harness does not
itself verify the freeze manifest; a future harness should enforce that check.

## Limitations
This is a deterministic simulation with mock tools, not a deployed agent runtime.
Regex destination checks, ticket binding and policy verification are not a substitute
for OS-level sandboxing, network egress controls or human authorization in production.
