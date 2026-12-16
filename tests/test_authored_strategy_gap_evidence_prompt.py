import json
from pathlib import Path

import pytest

from release_engine_v3.authored_document_contract import strategy_gap_evidence_instruction


CASES = (
    'SR-A12: reviewed access policy register and obtained owner confirmation; no approved policy exists.',
    'SR-B12: register not reviewed and owner response pending; policy is not assessed.',
    'SR-C12: approved access policy AC-17 rev. 3 is current; implementation not assessed.',
)


@pytest.mark.parametrize('lang,confirm_only,unknown,current', [
    ('en', 'only for a deficiency explicitly established', 'Needs verification', 'do not claim it is missing'),
    ('ar', 'فقط لنقص أثبته المصدر', 'بحاجة إلى تحقق', 'فلا تدّعِ غيابها'),
])
@pytest.mark.parametrize('evidence', CASES)
def test_case_evidence_and_uncertainty_travel_in_both_languages(lang, confirm_only, unknown, current, evidence):
    content = strategy_gap_evidence_instruction(lang, {'evidence': evidence})
    rules, payload = content.split('CASE_EVIDENCE_JSON:\n')
    assert confirm_only in rules and unknown in rules and current in rules
    assert json.loads(payload)['evidence'] == evidence
    assert not any(other in content for other in CASES if other != evidence)


def test_long_text_is_marked_partial_instead_of_losing_its_final_qualification():
    _, payload = strategy_gap_evidence_instruction('en', {'policy_content': 'a' * 6001}).split('CASE_EVIDENCE_JSON:\n')
    evidence = json.loads(payload)
    assert 'policy_content' not in evidence
    assert 'policy_content' in evidence['partial_fields']


def test_all_legacy_strategy_gap_prompt_branches_append_evidence_and_drop_confirmed_only():
    source = (Path(__file__).resolve().parents[1] / 'app.py').read_text()
    for mapping in ('_MISSING_SCHEMA_EN', '_MISSING_SCHEMA_AR', '_SCHEMA_PROMPTS_EN', '_SCHEMA_PROMPTS_AR'):
        prompt = source.split(f'{mapping} = {{', 1)[1].split("'gaps': (", 1)[1].split("'kpis': (", 1)[0]
        assert 'Confirmed only' not in prompt
        assert 'مؤكد فقط' not in prompt
        assert 'Missing Security Policy' not in prompt
    for name in ('_ms_prompt', '_srep_prompt'):
        assert f'{name} += strategy_gap_evidence_instruction(lang, data)' in source
