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

## Completeness and relevance are separate checks

Before authoring, derive a short coverage plan from the request: the required
sections for the selected mode and document type, each explicit user objective
or deliverable, applicable evidence, and the decision or action each optional
part would support. A board summary must not inherit implementation-only
sections from a detailed strategy. An omitted optional section is not a defect
when the request supplies no reason to include it.

At review, map every required item to a concrete location in the document and
map every optional heading or material row back to a user need, applicable
obligation, or decision. Fail on missing required content, duplicate substance,
unrelated sections and generic padding, even if a row or word floor passes.
If a necessary decision depends on missing information, ask for the precise
input before presenting a final conclusion; if it can be handled as an
assessment step, name the needed evidence rather than inventing a finding.
Measure coverage against this plan, not against document length.

For the source-bound Arabic technical Cyber/CCC strategy, gap guides and
framework-gap links follow the admitted source rows instead of requiring ten
rows in every assessment. The current table still requires two substantive
rows; a zero- or one-row assessment is not yet qualified. This change does
not adjust the independent framework, roadmap, KPI, risk or governance rules
or qualify other routes. Validate a four-row scoped case and the ten-row
broader regression through freeze and reopening.

## Advisory intake clarification

For an explicitly selected consulting or assurance strategy with no substantive
priority in the request or the owner's same-domain diagnostic, require one
question about the first decision or outcome before queuing generation. Save only
the allowed form inputs into the owner's dedicated clarification draft, never
overwrite a manual draft, and provide an explicit resume control. The answer
re-enters ordinary admission and quota checks; neither opening the draft nor
displaying the question may initiate generation. The draft is not a generated
document and cannot enter History as one or become export-eligible. This initial
flow does not checkpoint model-written sections after a paid run has begun.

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
