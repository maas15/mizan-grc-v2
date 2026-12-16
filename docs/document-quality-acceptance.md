# Mizan document quality acceptance

The release is not verified by a successful build, one passing strategy, a
registered schema, or a quality score alone. For each offered document type,
record the domain, language, mode, selected frameworks, exact build and
scenario. Report which checks were actually run. An offline provider replay is
not a live generation; do not mix those results.

| Document type | Minimum substantive checks beyond a structurally valid file |
|---|---|
| Detailed strategy | Named, measurable and nonduplicated objectives; evidence-backed gaps, executable initiatives, accountable owners, KPI/KRI targets and formulas, risk, maturity and framework traceability; preserve the same decisions in Preview, Word and PDF. |
| Policy | Scope and applicability, measurable mandatory statements mapped to the selected controls, owners, exceptions, deadlines, monitoring and review. Distinguish current practice from a recommendation. |
| Procedure | Trigger, roles, inputs, ordered executable steps, decision and exception paths, outputs and evidence of completion. Each step needs an owner. |
| Risk register | Risk event, cause, impact, consistent likelihood/impact and calculated rating, treatment, owner, due date and residual assumptions. A KRI is not a completion KPI. |
| Audit report | Scope, criteria, sampling or evidence limitations, linked evidence per finding, severity, actionable recommendation and accountable follow-up. Never report an unperformed test as a fact. |
| Roadmap/Gantt | Complete initiative coverage, realistic sequencing, dependencies, owners, timing, milestones/deliverables and a measurable acceptance criterion. |
| Executive summary | Decision needed, priority and trade-off, key risks, and explicit ask; numbers reconcile to the detailed source. |
| Gap assessment | Separate confirmed findings from open verification. Link each gap to a validated control, evidence, remediation and a usable implementation guide. |
| KPI framework | Distinct measured outcomes, scoped population, formula, unit, target comparator, frequency, owner, source and aligned guides. Identical measures cannot pass under alternate labels. |
| Governance model | Roles, named decisions, authority, committees, escalation, and a readable, consistent RACI with an accountable decision owner. |

For each offered combination in Arabic and English, prioritize the normal
operator entry point. Capture these gates independently:

1. **Source and contract:** verified framework/version where applicable;
   source-bound facts; no boilerplate, cross-domain leakage, undocumented
   claims, placeholder core fields or invented evidence. Where evidence is
   absent, label the limitation and propose a concrete verification step.
2. **Generate and refuse safely:** Test substantial complete and deliberately
   deficient variants offline without API credits. Capture section-level
   admissions, one bounded repair where permitted, and no persisted artifact
   on rejection. Confirm stable row identities and no negative side effects.
3. **Save and reopen:** Verify the numeric record ID and native History reopen
   as the owner. Compare Preview to the authoritative saved record, including
   values and direction of comparators; don't equate a task ID with a save.
4. **Download and inspect:** Separately inspect Word and PDF content and layout:
   section order, row heights, wrapping, pagination, headers, RTL alignment and
   parity of cells, values, evidence and footnotes. Treat manual visual
   findings as findings, not machine certification.
5. **Live acceptance:** Use approved synthetic cases only, with verified quota,
   the exact tested staging build and explicit separation from production.
   Record actual generation, save, History and each format; no inferred passes.
6. **Editorial review:** Check whether the result would support the stated
   decision or execution, not merely whether text fills the template. Compare
   a blinded sample against a strong consulting equivalent where available.
   A single mechanical score cannot establish that benchmark.

Current baseline: `golden_matrix.py` enumerates selected registry cases; it
does not prove each case generates. The PR146 worker replay covers the Arabic
technical cybersecurity strategy only. Use the existing policy/procedure,
risk/audit and cross-domain renderer tests as regression baselines, then
separate their verified behavior from live and editorial acceptance. Track
other outputs (Excel registers, dashboards, knowledge transfer) separately
when exposed in the product; these have different acceptance criteria.
