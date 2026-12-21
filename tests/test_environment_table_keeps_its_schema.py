"""The environment / threat table keeps its own columns in the export model.

It used to be rebound to the gap-table schema: the header became
"# | Gap | Description | Priority | Status" and the impact and treatment
cells were dropped.
"""
import professional_strategy_render as psr
from release_engine_v3.rel32_table_schema_binding import (
    apply_rel32_schema_binding_to_blocks,
    resolve_schema_id,
)

_LONG_ACTION = (
    'Establish an AI Governance Committee with an AI Ethics Officer to own '
    'compliance mapping across every deployed model and report quarterly')

_EN = f"""## 3. Regulatory Environment & Threat Landscape

| # | Dimension / Threat | Source / Signal | Potential Impact | Linked Initiative or Action |
|---|---|---|---|---|
| 1 | Regulatory non-compliance with lifecycle obligations | Gap in approval practice | Regulatory sanctions | {_LONG_ACTION} |
| 2 | Silent model drift in live services | No monitoring | Degraded decisions | Deploy a model monitoring framework |
"""

_AR = """## 3. البيئة التنظيمية والتهديدات

| # | البُعد / التهديد | المصدر / الإشارة | التأثير المحتمل | المبادرة أو الإجراء المرتبط |
|---|---|---|---|---|
| 1 | عدم الامتثال لمتطلبات دورة حياة النماذج | فجوة في ممارسات الاعتماد | عقوبات تنظيمية | إنشاء لجنة حوكمة الذكاء الاصطناعي |
"""


def test_schema_is_no_longer_an_alias_of_the_gap_table():
    assert resolve_schema_id('environment') == 'environment'


def test_english_table_keeps_four_columns_after_binding():
    tbl = psr.normalize_environment_table(_EN, 'en')
    blocks = apply_rel32_schema_binding_to_blocks(
        {'environment_context': {'tables': [tbl]}}, lang='en')
    out = blocks['environment_context']['tables'][0]
    assert out['header'] == [
        'Threat / Gap', 'Impact', 'Priority', 'Proposed Treatment']
    first = out['rows'][0]
    assert first[0] == 'Regulatory non-compliance with lifecycle obligations'
    assert first[1] == 'Regulatory sanctions'
    assert first[3] == _LONG_ACTION


def test_arabic_table_keeps_four_columns_after_binding():
    tbl = psr.normalize_environment_table(_AR, 'ar')
    blocks = apply_rel32_schema_binding_to_blocks(
        {'environment_context': {'tables': [tbl]}}, lang='ar')
    out = blocks['environment_context']['tables'][0]
    assert out['header'] == list(psr.SCHEMA_ENV_AR)
    first = out['rows'][0]
    assert first[1] == 'عقوبات تنظيمية'
    assert first[3] == 'إنشاء لجنة حوكمة الذكاء الاصطناعي'


def test_linked_action_is_used_as_the_treatment():
    tbl = psr.normalize_environment_table(_EN, 'en')
    assert tbl['rows'][1][3] == 'Deploy a model monitoring framework'


def test_explicit_treatment_column_still_wins():
    text = _EN.replace('Linked Initiative or Action', 'Proposed Treatment')
    tbl = psr.normalize_environment_table(text, 'en')
    assert tbl['rows'][0][3] == _LONG_ACTION


def test_long_treatment_does_not_block_the_pdf():
    tbl = psr.normalize_environment_table(_EN, 'en')
    model = {'blocks': {'environment_context': {
        'title': 'Environment', 'tables': [tbl]}}}
    warnings = psr.collect_vertical_stack_warnings(model)
    assert not [w for w in warnings
                if 'Proposed Treatment' in str(w)]


def test_long_threat_and_impact_cells_do_not_block_the_pdf():
    """Rows taken from a strategy generated on staging: the Impact column
    raised five unresolvable stack warnings and the PDF was refused."""
    text = """| # | Dimension / Threat | Source / Signal | Potential Impact | Linked Initiative or Action |
|---|---|---|---|---|
| 1 | Absence of a formal model inventory across the organization and its affiliated entities in every region | Decentralized AI adoption | Ungoverned AI systems operating outside the SDAIA AI Governance Framework, unquantifiable risk exposure | Deploy an enterprise-wide Model Inventory |
| 2 | AI model drift causing silent degradation of decision quality | No monitoring | Progressive erosion of service accuracy, undetected discrimination in citizen-facing outputs | Implement continuous model monitoring |
"""
    tbl = psr.normalize_environment_table(text, 'en')
    model = {'blocks': {'environment_context': {
        'title': 'Environment', 'tables': [tbl]}}}
    assert psr.collect_vertical_stack_warnings(model) == []
    assert tbl['rows'][0][1].endswith('unquantifiable risk exposure')
