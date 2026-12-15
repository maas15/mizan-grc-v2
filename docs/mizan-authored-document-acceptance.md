# Mizan acceptance for newly authored documents

This is a release gate, not example content or a legal/compliance certification. No
claim of release readiness is implied by the presence of this file. Do not seed
generated text with example documents from the test suite.

## One complete document first

On staging, submit the case as an ordinary user and record the runtime revision,
the input/scenario fingerprint, and the generation task. Use the first saved
Arabic cybersecurity strategy as the reference case; rerun the same case in
English separately when approved. Do not report a task ID as a document ID.

1. Admission: bind purpose, audience, scope, operating context, source dates
   and framework editions; distinguish what is observed, reported, assumed,
   proposed or unassessed. Clarify missing material inputs before model spend.
2. Generation: use only structural requirements and the case facts to author
   each section. Validate the typed result before generating a dependent
   section. Target failing rows only; preserve unrelated accepted rows.
   Never replace missing facts with a reusable draft or a compliance assertion.
3. Save and retrieval: return a persisted numeric document ID. Reopen it through
   ordinary History as the owner. Where supported, compare actual DOCX and PDF
   from that ID with Preview. An unverified or incomplete artifact must not be
   marked final. A fixture or offline replay cannot satisfy the live gate.
4. Editorial review: cite one actual executive decision, alternative/trade-off
   and stated uncertainty. Check two different objective → roadmap → KPI
   chains, including detection/recovery if in scope. Confirm that each KPI
   measures the same result and population, with compatible unit, comparator
   and period; state baseline evidence or collection gap, formula, data source
   and owner. Verify a concrete first deliverable and an evidence-bearing
   completion criterion. Percent within a deadline is not mean elapsed time.
5. Output review: inspect native tables/paragraphs and page breaks in both
   formats. Compare sampled cells with Preview, including numbers, units,
   dates, direction signs and Arabic ordering. Record checked pages/rows and
   what was not verified. Keep technical and editorial verdicts separate.

## Per-type acceptance, in Arabic and English

For each offered route/domain, test fresh authoring on two distinct synthetic
case profiles and a material-input-withheld control, in both languages.
Compare changing facts, measures and named owning roles within the same
language, then compare facts, figures and evidence between languages; do not
reward superficial wording variation. Missing evidence is not a finding.
Output text and evidence must be based on the user's case, not copied.
The sample below defines decision evidence, not text to emit.

| Document (route key) | Required editorial proof in addition to shared gates |
|---|---|
| Strategy (`strategy`) | Priorities and options rooted in context; measurable outcomes; matching risks, execution plan and KPI definitions. |
| Executive summary (`executive_summary`) | Decisions, material risk, trade-offs and near-term asks tied to the detailed source; no altered figures. |
| Policy (`policy`) | Applicability, enforceable rules, roles, exceptions, review cadence and evidence of operation. |
| Procedure (`procedure`) | Trigger, inputs, sequenced actions, responsible roles, outputs, exceptions, and a worked execution check. |
| Audit (`audit`) | Scope and sampling basis; every confirmed finding tied to criterion and inspectable evidence; distinguish untested from failed. |
| Risk register / assessment (`risk`) | Asset and scenario, cause/event/consequence, inherent vs residual rating and basis, accountable treatment and verification. |
| Risk appetite (`risk_appetite`) | Approved vs proposed tolerances, measurement boundaries, breach escalation and who may accept exceptions. |
| Roadmap (`roadmap`) | Accountable milestones, timing, dependencies, completion evidence and decision gates; Gantt agrees with schedule. |
| Governance model (`governance_model`) | Decision rights, delegated authority, committees, escalation and RACI with one accountable role per decision. |
| Gap assessment (`gap_assessment`) | Applicable criteria and evidence baselines; confirmed versus unassessed status; traceable finding IDs. |
| Gap remediation (`gap_remediation`) | Parent gap ID, priority and dependencies, owner, date, acceptance evidence and independent closure conditions. |
| Training (`training`) | Role-specific objectives, realistic exercises and evidence that learners can apply the skill. |
| Handoff (`handoff`) | Operational ownership, open decisions, acceptance criteria, runbook evidence and escalation, not generic Q&A. |

For each row record `source/CI`, `fixture save/History/exports`, `live ID/History`,
`Word`, `PDF`, and `editorial verdict` separately. A route marked **not run**
is not certified. A release declaration must state domains, languages and
document types qualified, and disclose incomplete rows.
