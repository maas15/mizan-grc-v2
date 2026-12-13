"""Focused checks for the contract used during staged strategy generation."""
import json

import pytest

from release_engine_v3.pr146_coverage_delta import merge_coverage_delta
from release_engine_v3.pr146_provider_contract import (
    CCC_KPI_REQUIREMENT_AR,
    CCC_ROADMAP_REQUIREMENT_AR,
    provider_foundation_prompt,
    provider_section_contract,
)
from tests.test_pr146_arabic_source_preservation import structural_application
from tests.test_pr146_ccc_delta_guide_identity import case, ccc_payload


@pytest.mark.parametrize('section,requirement', [
    ('kpis', CCC_KPI_REQUIREMENT_AR), ('roadmap', CCC_ROADMAP_REQUIREMENT_AR),
])
def test_cloud_clauses_follow_requested_framework_not_unrelated_sections(section, requirement):
    assert requirement in provider_section_contract(section, selected_ccc=True)
    assert requirement not in provider_section_contract(section, selected_ccc=False)
    assert requirement not in provider_section_contract('vision', selected_ccc=True)


def test_foundation_boundary_refuses_ambiguous_prompts():
    with pytest.raises(ValueError, match='provider_foundation_boundary_invalid'):
        provider_foundation_prompt('late and late', 'late')
    with pytest.raises(ValueError, match='provider_foundation_instruction_missing'):
        provider_foundation_prompt('opening clause late', 'late')


@pytest.mark.parametrize('cloud_scope', [False, True])
def test_valid_typed_kpi_can_still_fail_operational_cloud_gate(structural_application, cloud_scope):
    source, _, guides, plan, _ = case()
    app = structural_application
    payload = ccc_payload()
    if not cloud_scope:
        payload['row'].update(
            indicator='نسبة المصادقة متعددة العوامل للحسابات المميزة في المقر',
            formula='عدد حسابات المقر ذات MFA مختبر / إجمالي حسابات المقر المميزة × 100',
            source='مستودع التقارير السحابية وسجل اختبار MFA',
            owner='مدير الهوية السحابية',
        )
    candidate = merge_coverage_delta(plan, json.dumps(payload, ensure_ascii=False))
    assert all(guide in candidate for guide in guides)
    assert app._pr146_kpi_guides_complete(candidate, 'ar')
    from tests.test_pr146_ccc_delta_guide_identity import HEADER
    new_row = next(line for line in candidate.splitlines() if line.startswith('| 13 |'))
    assert bool(app._pr146_ccc_executable_evidence({'kpis': HEADER + '\n' + new_row})['measurable_kpi']) is cloud_scope
