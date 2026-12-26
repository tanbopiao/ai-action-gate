# AI Action Classification & Approval Gate · Reference Implementation v0.9

[简体中文](README.md) | English

A reference implementation aligned with the proposal
"AI Action Classification & Approval Gate (SOC scenario)" v0.5:
classification policy engine + approval gate + audit-chain loop
+ three reference operators (v0.6) + compliance report metrics (v0.7)
+ multi-writer audit layer (v0.8) + identity-registry tier binding (v0.9).
Zero external dependencies (Python standard library + unittest only),
written for review, with Chinese comments; every test case is annotated
with the acceptance-criterion entry it covers.

> Compliance note: this is a community practice tool for demonstration and
> self-checks. It is not an official evaluation tool and does not represent
> any official certification. The authors publish as "practitioners aligned
> with the standard".

## Agent quick access

```bash
# 1. install
git clone https://github.com/tanbopiao/ai-action-gate.git && cd ai-action-gate

# 2. verify
python3 -m unittest discover -s tests -v
```

Full self-setup manual (environment → install → integration → verification →
FAQ): **[docs/agent-setup.md](docs/agent-setup.md)**; when to use which
component: root-level `SKILL.md`.

## Running

```bash
python3 -m unittest discover -s tests -v
```

71 test cases in total: the base suite covers acceptance criteria 1–10 and 12,
plus v0.6 operator tests (`tests/test_operators.py`), v0.7 report metrics
tests (`tests/test_metrics.py`), v0.8 multi-writer tests
(`tests/test_multi_writer.py`) and v0.9 identity-tier tests
(`tests/test_identity_tier.py`).

## Module structure

| Module | Responsibility | Proposal entries |
|---|---|---|
| `models.py` | ActionRequest / EvidenceItem (structured evidence, source tiers) / Decision; asset-tier and reversibility constants | M13, §3.1/3.2 |
| `rules.py` | Rule table: hot update, change-diff return, specificity-first matching, None on miss | M6 |
| `classifier.py` | Classifier: role-boundary checks, evidence sufficiency (uncertain exit), irreversible L2 floor, fail-closed rules, confidence never used for classification | M3/M4/M15/M18 |
| `audit.py` | Audit chain: forward-pointer hash chain, break detection, replay, anchor-hash verification | M7, M8 |
| `queue.py` | Approval queue: dedup, per-engine limits, tiered batch caps, priority (asset tier × risk), backlog escalation | M11, M16 |
| `approval.py` | Approval engine: state machine (modified forces reclassification), two-person approver registry, break-glass cross-source checks with mandatory review, decision packages (evidence before argument), canary decoys | M5/M9/M10/M14 |
| `adapters.py` | Asset-context adapter (cache TTL, no-backend degradation), event-context adapter; v0.6: resilient backend operators (timeout/retry/degrade) + CMDB/alert-chain mock reference operators | M1 |
| `gate.py` | ActionGate orchestration: fail-closed, overload all-L2 conservative mode, suspension ceiling to human, missing asset tier treated as core, rule/approver changes enter the audit chain; v0.6: factory rule-set install/uninstall (changes audited); v0.7: execution write-back (executed / rolled_back) and report entry | M1/M2/M12/M7 |
| `metrics.py` | Compliance report metrics (v0.7): classification coverage, approval latency P50/P95, interception rate (L2/L3 share), rollback success rate, mis-action rate, canary catch rate, batch-cap triggers; read-only, never writes the chain | Part 2 "gate compliance report" |
| `multi_writer.py` | Multi-writer audit layer (v0.8): per-writer hash chains + periodic chain-tip anchoring merged into an append-only ledger; triple verification = per-chain verify + per-anchor chain check + anchor self-consistency | Concurrent multi-agent audit (single-writer constraint lifted) |

## v0.6 reference operators (phase 1)

| Operator | Content | Notes |
|---|---|---|
| Adapter backends | `ResilientBackend` (timeout budget / limited retry / exponential backoff / degrade to None) + `MockCmdbBackend` / `MockAlertChainBackend` | Replace with real CMDB/SIEM clients in production; credentials come from separate storage, never the codebase |
| Built-in rule set | `DEFAULT_SOC_RULES`: read-only L0, reversible disposal of general assets L1, account disable / network isolation L2; `install_default_rules` / `remove_default_rules` switches | Can be turned off wholesale; uninstall or miss still fails closed to L2; changes go through M7 governance into the audit chain |
| Audit persistence | `AuditSink` interface (database sink left as an extension point) + `FileAuditSink` (JSONL append + anchor persistence) + `restore` (refuses broken chains) + `export_anchor` (periodic anchor export) | Append-only, never rewrites history; chains are verified before restore, tampered chains are refused |

## v0.7 compliance report metrics (phase 2)

| Metric | Definition | Source |
|---|---|---|
| Classification coverage | Share of actions that received a classification verdict (governance pseudo-actions excluded) | Audit-chain classify events |
| Approval latency P50/P95 | classify → approve time distribution (seconds) | Audit event timestamps (events carry ts since v0.7) |
| Interception rate | L2/L3 share of classified verdicts | Audit-chain classify events |
| Rollback success rate | Successful rollbacks over attempted rollbacks | `mark_rolled_back` write-back events |
| Mis-action rate | Rollbacks over (executed + rolled back) | Execution/rollback write-back events |
| Canary catch rate | Share of decoy verdicts seen through by approvers (M14) | Approval-engine canary counters |
| Batch-cap triggers | Queue-governance counter (M16) | Queue counters |

Aggregation is read-only; `gate.metrics()` outputs the report directly and
`compute_metrics(events)` lets integrators aggregate on their own.

## v0.8 multi-writer audit layer (phase 3)

With concurrent agents, a single-writer file audit chain gets overwritten.
v0.8 layers "per-chain anchored merging" on top of the verified kernel
(classifier, hash chain, metrics) without touching it:

| Component | Content | Notes |
|---|---|---|
| Independent chains | One `AuditChain` per writer, separate persistence directories; serial within a writer, naturally concurrent across writers | Reuses v0.6 persistence operators, kernel untouched |
| Ledger | `AnchorLedger`: append-only ledger of chain-tip anchors, entries independently re-hashable | Thread-lock protected appends |
| Hub | `MultiWriterAuditHub`: `chain_for` creates chains, `register` adopts existing chains (no migration, no rewrite), `anchor_all` periodic anchoring, `verify` triple verification | Pilot single-writer chains upgrade smoothly |
| Verification | Per-chain verify + per-anchor chain check + anchor self-consistency; history rewrites, tail truncation, missing chains all fail | Verification always reads the persistence layer |

The alternative "central write service" (all writes through one entry) would
be a new single point of failure and was replaced by per-chain anchored merging.

## v0.9 identity-registry tier binding (phase 4)

Asset tiers no longer depend on live queries to external asset systems; an
identity-code registry provides them, and the tier source is written into
classification audit events, traceable to the identity code:

| Component | Content | Notes |
|---|---|---|
| `IdentityRegistryBackend` | Asset-tier registry: `{asset_id: {"tier", "identity_code"}}`; `get_tier_source` returns the identity code behind a tier | Unregistered assets return None and fail closed to the highest tier |
| Tier-trust discipline | Tiers follow the registry, never the submitter's self-report (prevents downgrade arbitrage: an AI self-reporting a low tier to slip through L1) | `_enrich` overwrites the target tier with the registry tier |
| Source traceability | Classification audit events carry `tier_sources` (asset → identity code); missing tiers log `degraded_missing`, legacy backends log `external_query` | Every verdict can answer "who set this tier" |

## Delivery documents (docs/)

| Document | Content |
|---|---|
| [`docs/交付材料包.md`](docs/交付材料包.md) | AI+SOC security operations (critical-infrastructure scenario) delivery pack: scenario proposal (17 sections) + boundary integration + spec-pack references + evidence appendix |
| [`docs/规范包三件套.md`](docs/规范包三件套.md) | Integration spec (L0–L3, decision discipline, deployment requirements, acceptance criteria) + standard mapping table (M1–M18) + self-test report and compliance-statement templates |

## Acceptance-criteria mapping (automated coverage)

| Criterion | Covering cases (tests/test_gate.py) |
|---|---|
| 1 Classification rules & defaults | `test_no_rule_match_defaults_L2`, `test_irreversible_floor_L2`, `test_confidence_not_used`, `test_uncertain_exit`, `test_conflicting_sources_uncertain` |
| 2 State machine & break-glass | `test_modified_must_reclassify`, `test_breakglass_independent_source`, `test_breakglass_freeze_unreviewed` |
| 3 Two-person approval | `test_approver_change_two_person`, `test_two_person_rule_for_core_irreversible` |
| 4 Queue governance | `test_priority_core_first`, `test_dedup`, `test_engine_rate_limit`, `test_batch_cap`, `test_backlog_escalation` |
| 5 Overload & suspension | `test_overload_conservative_mode`, `test_suspension_timeout` |
| 6 Decision packages & canary | `test_decision_package_evidence_first`, `test_canary_injection`, `test_low_tier_evidence_no_auto` |
| 7 Audit chain | `test_chain_verify_and_replay` |
| 8 Missing-context degradation | `test_missing_asset_tier_degrades_to_core`, `test_missing_event_context_no_auto` |
| 9 Fail-closed | `test_fail_closed_on_internal_error` |
| 10 Changes enter audit | `test_rule_change_in_audit`, `test_approver_change_in_audit` |
| 12 Role boundaries | `test_role_boundary_violation` |

Criterion 11 (multi-engine concurrent stress test) is phase-1 design,
phase-2 verification, out of scope for this pack.

## Red-team self-attack

`redteam/redteam_v1.py` ships 12 attack classes (role self-declaration,
evidence forgery, queue flooding, batch splitting, break-glass
self-declaration, audit-chain rewrite, time-window specification,
unauthorized denial, process stalls, queue bypass, suspension timeout, etc.):

```bash
python3 -m redteam.redteam_v1
```

Round-1 result: 12 attempts, 5 landed, 7 blocked; the five implementation
defects (time-window parameters, unauthorized denial, post-modification
stalls, queue bypass, suspension timeout) are all fixed; the rest are design
boundaries (they rely on trusted sources at the deployment layer). See the
red-team report for details.

## Boundaries & disclaimer

- This is a reference implementation; adapters are not wired to real
  SIEM/EDR backends by default. v0.6 provides mock integration operators and
  resilient wrappers — swap them in for real backends. A None from an adapter
  degrades fail-closed.
- No data is collected or sent anywhere. Since v0.6 the audit chain supports
  file persistence and anchor export; production deployments should use a
  database sink with off-site anchoring.
- Phase-2 verification items (empirical parts of M15/M17/M18) are in proposal
  v0.5.

## Skill packaging

The repo root carries `SKILL.md` (Agent Skills format): name/description
frontmatter + usage and output notes, ready to attach to skill-capable agents.

## License

Apache-2.0

## Contact

- Email: [195162494@qq.com](mailto:195162494@qq.com)
- Website: [huodouai.com](https://www.huodouai.com)
