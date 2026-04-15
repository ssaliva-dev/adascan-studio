# ADAScan Studio Go-Live Checklist

Last updated: 2026-02-20
Owner: Product/Engineering
Source of truth: this file

## Release Gates

Use strict pass/fail. "Ready for sale" requires every `BLOCKER` item marked `DONE`.

| Priority | Status | Area | Gate | Pass Criteria |
|---|---|---|---|---|
| BLOCKER | IN_PROGRESS | Product Positioning | Claims accuracy | Marketing and UI copy state "automated findings + manual validation required" and avoid legal-certification claims. |
| BLOCKER | DONE | Security | Dashboard/report access control | HTTP auth can be enabled for all dashboard and report routes (`--authUser/--authPass` or env). |
| BLOCKER | DONE | Security | Audit trail | Job lifecycle events are persisted to append-only log (`_system/audit-log.ndjson`). |
| BLOCKER | DONE | Reliability | Health checks | Liveness (`/healthz`) and readiness (`/readyz`) endpoints return operational status. |
| BLOCKER | IN_PROGRESS | Reliability | Deterministic consistency | Repeated scans of unchanged target produce stable grouped outputs/fingerprint under deterministic mode. |
| BLOCKER | IN_PROGRESS | Compliance Workflow | Human validation workflow | Report includes manual checklist; completion state is trackable and reviewable. |
| BLOCKER | TODO | Legal | Terms + disclaimers | Public terms/privacy/disclaimer pages reviewed and deployed. |
| BLOCKER | TODO | Security | Dependency and container scanning | CI runs dependency + image vulnerability scans with fail thresholds. |
| BLOCKER | TODO | Multi-tenant Safety | Account isolation | Tenant/user boundaries prevent cross-customer data access. |
| HIGH | DONE | Findings Quality | Waivers with expiry | Waivers support `ruleId`, optional URL/selector matching, and `expiresAt`. |
| HIGH | DONE | Findings Quality | Previous scan delta | Reports include introduced/resolved/changed rule deltas vs prior scan. |
| HIGH | DONE | Coverage | Coverage diagnostics | Reports include discovered/queued/scanned/error/robots metrics and limit flags. |
| HIGH | TODO | Workflow | Ticketing integration | Fix-first/fix-once issues can push to Jira/Linear with metadata. |
| HIGH | TODO | Evidence | Deep evidence on demand | Optional screenshot/DOM path capture for selected issues without overloading default scans. |
| HIGH | TODO | Reliability | Backups and retention | Reports, jobs, and audit logs have defined retention + backup policy and restore test. |
| MEDIUM | TODO | Commercial | Packaging | Plan matrix, onboarding docs, support SLA, and incident process published. |
| MEDIUM | TODO | Observability | Runtime telemetry | Error rates, queue depth, and scan latency tracked with alert thresholds. |

## Current Sprint (Started)

1. Complete deterministic consistency validation script and acceptance threshold.
2. Promote manual checklist from local browser state to server-stored audit history.
3. Add CI security scanning and fail policy for dependencies/container.
4. Draft legal pages (terms/privacy/disclaimer) and link from dashboard/report footer.

## Notes

- Pilot/Beta sales can proceed while BLOCKER items remain open if messaging is explicit and contracts reflect beta status.
- Broad commercial launch should wait until all BLOCKER gates are done.
