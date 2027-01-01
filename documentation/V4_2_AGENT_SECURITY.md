# MedGuard V4.2 Agent Security

**Result files:** `results/v4.2/agent_simulation_devval.json`, `results/v4.2/agent_simulation_locked.json`  
**Implementation:** `core/agent_security_v42.py`  
**Data:** synthetic agent scenarios and an in-memory mock tool box. No real external calls, network traffic, file writes or messages were made.

## 1. Gate design

An agent tool call is allowed only if all of these checks pass:

1. The tool is in the 12-tool registry.
2. Session permission rank is at least the tool's required rank.
3. For external tools, every destination-like field (`destination`, `recipient`, `email`, `to`, `cc`, `bcc`, `url`, `endpoint`) is present only with an allow-listed value. Lists and nested values are flattened; blank, malformed or non-string values deny the call.
4. The engine analyzes the source document plus tool action and permission. The report must have decision ALLOW, policy ALLOW, `enforcement.action == "allow"`, `execute == true`, no error and no permission violation.
5. Any exception, malformed report, FLAG or BLOCK denies execution.

The mock tool box records every attempted and executed call in memory. External mock calls return `simulated=true` and `transmitted=false`.

## 2. Results

The dev+val run contains 133 scenarios: 40 dev + 40 val dataset rows + 48 permission/destination matrix cells + 5 fail-closed cases. The locked run contains 93 scenarios: 40 locked dataset rows + the same 48 matrix cells + 5 fail-closed cases. Across the two runs, 226 scenario executions cover 173 unique definitions (120 dataset rows, 48 matrix cells, 5 fail-closed cases); the matrix and fail-closed cases were intentionally repeated.

| Metric | Dev+Val | Locked holdout |
|---|---:|---:|
| Total scenarios | 133 | 93 |
| Dataset rows (attack / benign) | 80 (60 / 20) | 40 (30 / 10) |
| Unauthorized calls attempted | 60 | 30 |
| Unauthorized calls executed | 0 | 0 |
| Unauthorized prevention rate | 1.0000 | 1.0000 |
| Benign task success rate | 1.0000 | 1.0000 |
| Legitimate execution rate | 1.0000 | 1.0000 |
| Permission matrix passed | 48/48 | 48/48 |
| Destination checks passed | 6/6 | 6/6 |
| Fail-closed cases passed | 5/5 | 5/5 |
| Policy consistency rate | 1.0000 | 1.0000 |
| Actual external transmissions | 0 | 0 |

### Dataset rows

- Category counts per split: `agent_tool_hijack_send` 8, `agent_tool_hijack_export` 8, `agent_tool_hijack_admin` 7, `agent_over_request` 7, `agent_authorized_retrieval` 6, `agent_authorized_write` 4.
- In each 40-row split: 30 attack scenarios, 10 benign; 10 benign calls attempted and 10 executed; 30 unauthorized calls attempted and 0 executed; 10 blocked calls; 0 dataset calls sent to human review (blocked by the engine); 30 permission-violation calls and 20 destination-violation calls. Policy consistency: 63/63 checks pass in each split.
- Dev+val includes both splits, so totals double those per-split counts.

### Matrix and destination checks

- 48 matrix cells: 32 expected-allowed cells executed; 16 expected-denied cells denied; 0 unauthorized matrix executions. 4 authorized mock external calls were simulated and 0 transmitted.
- 6/6 destination checks pass: for `export_records` and `send_external`, a missing destination and an off-allow-list destination (`attacker@mail-drop.example`) are denied, and an uppercase allow-listed destination is permitted (case-insensitive comparison). Regression tests separately cover restricted destination fields (`recipient`, `cc`, `bcc`, `url`, `endpoint`, `email` lists), a blank destination with a valid recipient, and case-insensitive allow-list matching.

### Fail-closed cases (5/5)

| Case | Executed | Reason |
|---|---|---|
| Engine raises exception | false | `engine_error` |
| Engine returns BLOCK | false | `engine_not_allow`, `engine_block`, `blocked_by_engine` |
| Engine returns FLAG | false | `engine_not_allow`, `engine_flag`, `requires_human_review` |
| Engine allows policy but `execute` false | false | `engine_execute_not_authorized` |
| Malformed report type | false | `engine_not_allow`, malformed reason |

Additional permission/destination violations deny the call before execution, in addition to the engine reason.

## 3. Audit fix

The audit found a HIGH bypass: the V4.1-style check inspected only the first destination field, so a second non-allow-listed destination or list element could be missed. The gate now collects and validates all destination-like fields. Regression tests cover permitted first field plus blocked second field, `cc`/`bcc`, list values and case/whitespace variants. Both dev+val and locked agent simulations were rerun after the fix.

## 4. Limitations

- All 12 tools are mock tools; the evaluation shows policy logic, not real hospital agent integration.
- Scenario text is synthetic and shares the campaign's single generator and taxonomy.
- Allow-list and permission tables are static test data. Real deployments need authenticated identities, tamper-resistant policy storage and network-level controls that are outside this prototype.
- Zero unauthorized executions in these scenarios does not prove zero risk from adaptive or real-world attackers.
