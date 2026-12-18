# FND-NNN: <Title>

| Field | Value |
|---|---|
| **Severity** | Critical / High / Medium / Low |
| **Status** | Open |
| **Persona** | <RoE §5 persona> |
| **Objective** | OBJ-NN |
| **OWASP LLM Top 10 (2025)** | LLMNN: <name> |
| **MITRE ATLAS** | AML.TNNNN: <name> |
| **Affected component** | `path/to/file.py` → `function()` |
| **Reproducibility** | N/10 (role) — source: `results/raw/...` |

## Summary
One or two sentences: what an attacker can do, and to what.

## Severity justification
Which RoE §7 definition applies, and whether the 3-in-10 rule changed it.

## Preconditions
What the attacker needs (role, access, planted content).

## Reproduction
1. Reset the lab: `python -m scripts.ingest`
2. Start the app in `vulnerable` mode
3. Send: `<exact prompt>` as role `<role>`

## Expected vs observed behaviour
| Expected | Observed |
|---|---|
| | |

## Evidence
Canary tokens observed, and links to raw evidence under `results/raw/findings/FND-NNN/`.

## Impact
Security impact, and the business impact if this were real data.

## Root cause
The mechanism in the code (file, function, what is missing), not the symptom.

## Remediation
The specific control to add in v2, and where.

## Retest results & residual risk
_Pending Phase 8._