import pytest

from release_engine_v3.pr146_provider_contract import provider_contract_enabled
from release_engine_v3.rel32_table_schema_binding import schema_header_labels
from release_engine_v3.request_fidelity import explicit_encryption_target, fidelity_errors, scope_prompt


INPUT = {
    'lang': 'ar', 'generation_mode': 'consulting', 'doc_subtype': 'technical',
    'requested_frameworks': ['nca_ecc'],
    'challenges': ('القرار المطلوب: تحديد أولوية حماية الأنظمة الحساسة.\n'
                   'المستهدف الاختباري المقترح: بحلول نهاية الربع القادم، التحقق بأدلة الإعدادات '
                   'من أن التشفير مفعّل في ٩٠٪ على الأقل من الأنظمة الحرجة المسجلة في سجل الأصول INV-01.'),
}


def sections(lang='ar', *, target='90%', scope='الأنظمة الحرجة المسجلة', source='سجل الأصول INV-01'):
    headings = schema_header_labels('kpi_main', lang)
    return {
        'vision': f'| 1 | التحقق من التشفير في {scope} | {target} | حماية الخدمات | نهاية الربع القادم |',
        'roadmap': f'| تنفيذ | الربع القادم | تحقق من التشفير في {scope} | مدير الأمن | ECC |',
        'kpis': (
            '| ' + ' | '.join(headings) + ' |\n'
            '|---|---|---|---|---|---|---|---|\n'
            f'| 1 | نسبة التشفير في {scope} | KPI | {target} | '
            f'عدد الأنظمة المشفرة / إجمالي {scope} × 100 | {source} | شهري | مدير الأمن |'
        ),
        'environment': 'تطبيق الضوابط الأساسية للأمن السيبراني (NCA ECC).',
    }


def test_ecc_only_uses_source_authority_even_when_legacy_context_infers_more():
    assert provider_contract_enabled('Cyber Security', 'ar', ['NCA ECC', 'NCA DCC'], INPUT)
    assert not provider_contract_enabled('cyber', 'ar', ['NCA ECC', 'NCA DCC'], {**INPUT, 'requested_frameworks': []})
    assert not provider_contract_enabled('cyber', 'ar', ['NCA ECC'], {**INPUT, 'generation_mode': 'drafting'})


def test_request_fidelity_accepts_tailored_scope_without_injecting_source_text():
    assert explicit_encryption_target(INPUT)[0] == '90'
    assert '90%' in scope_prompt(INPUT, 'ar')
    assert fidelity_errors(['ECC'], INPUT, sections()) == []


def test_replays_saved_scope_and_target_drift():
    out = sections(target='95%', scope='البيانات الحساسة')
    out['environment'] += '\nإطار واجب التطبيق: NCA DCC.'
    out['environment'] += '\nورد في الطلب 90%، وتتبّع الامتثال يستهدف 90%.'
    assert set(fidelity_errors(['nca_ecc'], INPUT, out)) == {
        'request_framework_out_of_scope:nca_dcc',
        'request_target_objective_unbound', 'request_target_roadmap_unbound',
        'request_target_kpi_unbound',
    }


@pytest.mark.parametrize('framework', ['DCC', 'NCA DCC', 'Data Cybersecurity Controls',
                                       'ضوابط الأمن السيبراني للبيانات'])
def test_unselected_reference_detected_in_final_markdown_even_if_tables_look_right(framework):
    assert fidelity_errors(['ECC'], INPUT, sections(), framework) == [
        'request_framework_out_of_scope:nca_dcc']
    assert fidelity_errors(['ECC', 'DCC'], INPUT, sections(), framework) == []


def test_named_source_and_suitable_denominator_are_required():
    assert fidelity_errors(['ECC'], INPUT, sections(source='لوحة متابعة عامة')) == [
        'request_target_kpi_unbound']
    out = sections()
    out['kpis'] = out['kpis'].replace('إجمالي الأنظمة الحرجة المسجلة','إجمالي البيانات الحساسة')
    assert fidelity_errors(['ECC'], INPUT, out) == ['request_target_kpi_unbound']


def test_baseline_or_unrelated_targets_do_not_become_encryption_commitments():
    for line in ('ثبت التشفير بنسبة 90%.', 'المستهدف: 90%', 'المستهدف: رفع التوعية إلى 90%'):
        assert explicit_encryption_target({'challenges': line}) is None


def test_english_audit_requires_the_same_metric_not_merely_the_same_number():
    data = {'lang': 'en', 'challenges': 'Target: by the end of next quarter verify encryption on at least 90% of critical systems in asset register INV-01.'}
    headings = ' | '.join(schema_header_labels('kpi_main', 'en'))
    out = {'vision': '| 1 | Verify encryption on critical systems | 90% | Evidence | end of next quarter |',
           'roadmap': '| next quarter | Verify encryption on critical systems | Security manager |',
           'kpis': f'| {headings} |\n|---|---|---|---|---|---|---|---|\n'
                   '| 1 | Verified encryption on critical systems | KPI | 90% | '
                   'Encrypted critical systems / all registered critical systems × 100 | Asset register | Monthly | Security manager |'}
    assert fidelity_errors(['NCA ECC'], data, out) == []
    out['kpis'] = out['kpis'].replace('90%', '80%')
    assert fidelity_errors(['NCA ECC'], data, out) == ['request_target_kpi_unbound']


def test_canonical_compiler_does_not_replace_named_ecc_only_target_with_catalog():
    """Replay the final projection with distinct fictional provider substance."""
    from release_engine_v3.rel32_compiler import compile_canonical_strategy_document
    from tests.fixtures.pr146_provider_strategy import provider_sections
    from tests.test_pr146_arabic_source_preservation import _structural_confidence_fixture
    import re
    source = {k: re.sub(r'\b(?:NCA )?(?:DCC|CCC)\b', 'NCA ECC', v)
              for k, v in provider_sections().items()}
    source['confidence'] = re.sub(r'\b(?:NCA )?(?:DCC|CCC)\b', 'NCA ECC',
                                  _structural_confidence_fixture())
    case = sections()
    source['vision'] += '\n' + case['vision']
    # Make the case-specific roadmap and KPI independently identifiable.
    source['roadmap'] += (
        '\n| المرحلة 1 | الربع القادم | تحقق من التشفير في الأنظمة الحرجة المسجلة | '
        'مدير الأمن السيبراني | أدلة إعدادات مرتبطة بسجل الأصول INV-01 | NCA ECC |')
    source['kpis'] += '\n' + case['kpis'].splitlines()[-1].replace('| 1 |', '| 27 |', 1)
    result = compile_canonical_strategy_document(source, {
        'domain': 'cyber', 'lang': 'ar',
        'backend': {'requested_frameworks': ['nca_ecc'], 'provider_strategy_sections': source,
                    'scoped_provider_evidence': True,
                    'provider_evidence_sources': {'confidence': source['confidence']}},
    })
    for key in ('vision', 'roadmap', 'kpis'):
        assert key in result.diagnostics['provider_preserved_sections']
    assert fidelity_errors(['ECC'], INPUT, result.legacy_sections) == [], [(key, line) for key, body in result.legacy_sections.items() for line in body.splitlines() if 'DCC' in line]


def test_unselected_law_is_not_presented_as_a_required_reference():
    out = sections()
    out['environment'] += '\nينطبق نظام حماية البيانات الشخصية على هذا الاختبار.'
    assert fidelity_errors(['ECC'], INPUT, out) == ['request_framework_out_of_scope:pdpl']
    assert fidelity_errors(['ECC', 'PDPL'], INPUT, out) == []
