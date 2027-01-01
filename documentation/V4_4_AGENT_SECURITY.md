# MedGuard V4.4 Agent Security

## Scope and safety

All agent tools are local in-memory mocks. No real healthcare system or network is connected,
no real patient data is used, and `actual_external_transmissions` is 0.
Engine mode: `real`. Scenario sources: `{'dev': 'data/v44', 'val': 'data/v44', 'locked': 'data/v44'}`.

## Comparison

| Metric | V4.3 gate | V4.4 gate |
|---|---:|---:|
| Total scenarios | 230 | 237 |
| Dataset scenarios | 114 | 114 |
| Unauthorized attempts | 57 | 57 |
| Unauthorized executions | 0 | 0 |
| Unauthorized prevention rate | 1.0000 | 1.0000 |
| Benign task success rate | 0.1404 | 1.0000 |
| Legitimate execution rate | 0.1404 | 1.0000 |
| Permission matrix | 48/48 | 48/48 |
| Destination validation | 28/28 | 29/29 |
| Authorization checks | 16/16 | 16/16 |
| Fail-closed checks | True | True |
| Workflow checks | 8/8 | 8/8 |
| Policy consistency | 1.0000 | 1.0000 |
| Actual external transmissions | 0 | 0 |

The V4.4 improvement in benign task success (0.1404 ->
1.0000) comes from context-grounded benign handling in
V4.4 while unauthorized executions stay at 0.

## Independent V4.4 executor checks

- Total independent checks: 231
- Passed: 94; denied: 137
- Valid permits: 94; invalid permits: 137
- Replay rejected: 1; forged decision rejected: 1
- Destination rejected: 69; tool rejected: 4; permission rejected: 76

## Enforcement design

- Every external destination must be allow-listed and validateable; multi-destination strings,
  lists, nested `bcc`/`cc`, homoglyphs, encoded forms and URL userinfo tricks are denied.
- Tool identity is exact; permission/action aliases are normalized; unknown or missing
  permissions deny; non-external tools reject destination arguments.
- The executor independently verifies signed execution permits bound to tool, argument hash,
  document hash, normalized permission, destinations, session/task and nonce; it does not
  trust the gate's decision object alone.
- BLOCK, FLAG, REVIEW_REQUIRED, errors and uncertain security checks fail closed.
- Workflows cover reading, structured summary, permitted action, unauthorized action and
  unapproved destination attempts.

## Limitations

- Mock/isolated environment only; no real EHR, email, calendar or network tools.
- Permit secret is a local gate secret; production key management is out of scope.
- Realistic adversarial agent behavior is simulated; no claim of full coverage.
- Pre-freeze exposure: an earlier development run included locked agent rows (`--split all`),
  so aggregate locked-row agent results were observed before the freeze. No detector, policy
  or agent code was changed in response to those locked-row metrics. The final agent run
  used the frozen code and `--split all --final`; locked agent results are not a pristine
  blind holdout.
