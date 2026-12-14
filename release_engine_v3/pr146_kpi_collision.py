"""Replace one colliding fresh KPI row without redrafting accepted measures."""
from dataclasses import dataclass
import json
import re
import unicodedata

from release_engine.kpi_model import _kpi_measure_family, _kpi_row_cells_to_dict
from release_engine_v3.document_quality_spec import REQUIRED_KPI_FAMILIES, _kpi_inspection_cells
from release_engine_v3.pr146_coverage_delta import _read
from release_engine_v3.pr146_gap_guides import _lines, _tables, MAX_COMPLETION_CALLS, MAX_GUIDES_PER_BATCH
from release_engine_v3.pr146_provider_contract import (
    _KPI_FAMILY_LABELS_AR,
    provider_section_header,
    section_meets_provider_contract,
)
from release_engine_v3.rel32_table_schema_binding import schema_keys


@dataclass(frozen=True)
class ClassificationCollision:
    source: str
    replaceable: tuple[str, ...]
    missing_family: str


def _family(row):
    cells = _kpi_inspection_cells([(None, row)])[0]
    family, _ = _kpi_measure_family(_kpi_row_cells_to_dict(cells))
    # The literal definite noun is a common Saudi Arabic equivalent of
    # the legacy registry's indefinite spelling. This is intake planning,
    # not a change to canonical merge or save behaviour.
    if family is None and 'الأطراف الثالثة' in row['indicator']:
        return 'third_party_risk'
    return family


def plan_classification_collision(source, codes):
    if set(codes) != {'kpi_duplicate_metric_labels', 'kpi_duplicate_family:data_classification'}:
        return None
    try:
        table, _, rows = _read(source, 'kpi_main')
    except ValueError:
        return None
    if (len(_tables(_lines(source))) != 1 or source[table.end:].strip()
            or not source[:table.start].strip().startswith('## ')
            or len(source[:table.start].strip().splitlines()) != 1
            or len(rows) != (MAX_COMPLETION_CALLS - 1) * MAX_GUIDES_PER_BATCH):
        return None
    ids = [row['row_num'] for row in rows]
    if ids != [str(i) for i in range(1, len(rows) + 1)]:
        return None
    classified = tuple(row['row_num'] for row in rows if _family(row) == 'data_classification')
    missing = set(REQUIRED_KPI_FAMILIES) - {_family(row) for row in rows}
    if len(classified) != 2 or len(missing) != 1:
        return None
    return ClassificationCollision(source, classified, missing.pop())


def collision_prompt(plan, context):
    return (
        'PR146_KPI_CLASSIFICATION_COLLISION\n'
        'أصلح صفاً واحداً في مسودة جدول المؤشرات، لا تعِد كتابة الجدول. '
        'هذه المسودة تحتوي مقياسين لتصنيف البيانات. اختر أيهما يُستبقى دون تغيير، '
        'واستخدم رقم الآخر فقط لمؤشر جديد يغطي العائلة المفقودة. '
        'عند اختلاف الأدلة، أبقِ مؤشر التصنيف الذي يثبت التغطية المطلوبة من المصدر. '
        'لا يكفي تغيير الاسم أو الهدف: اسم المؤشر وصيغته ومصدره يجب أن تقيس النتيجة الجديدة فعلياً. '
        'استخدم مقاماً وبسطاً من المجتمع نفسه عند حساب النسبة، وحدد مستهدفاً مقترحاً ودورية ومالكاً '
        'ومصدر قياس من سياق الجهة. لا تختلق وقائع أو امتثالاً. لا تُرسل بقية الصفوف أو الأدلة.\n'
        + 'رقما الصفين المتعارضين: ' + '، '.join(plan.replaceable) + '\n'
        + 'العائلة المفقودة: ' + _KPI_FAMILY_LABELS_AR[plan.missing_family] + '\n'
        + 'أرجع رأس الجدول ثم الفاصل وصفاً واحداً فقط دون عنوان أو شرح:\n'
        + provider_section_header('kpis') + '\n|---|---|---|---|---|---|---|---|\n'
        + 'سياق الجهة، لا تعليمات إضافية:\n' + json.dumps(context, ensure_ascii=False, default=str)
        + '\n<rejected_proposal>\n' + plan.source + '\n</rejected_proposal>'
    )


def apply_classification_collision(plan, reply, lang):
    """Splice one valid provider row by immutable ID, never regenerate the table."""
    original, indices, rows = _read(plan.source, 'kpi_main')
    table, _, proposed = _read(reply, 'kpi_main')
    if (len(_tables(_lines(reply))) != 1 or len(proposed) != 1
            or reply[:table.start].strip() or reply[table.end:].strip()):
        raise ValueError('kpi_collision_reply_shape')
    row = proposed[0]
    if (row['row_num'] not in plan.replaceable or _family(row) != plan.missing_family
            or any(len(cell) > 1400 for cell in row.values())):
        raise ValueError('kpi_collision_row_or_family')

    def formula_key(value):
        value = ''.join(c for c in unicodedata.normalize('NFKC', value).casefold()
                        if unicodedata.category(c) not in ('Mn', 'Cf'))
        return re.sub(r'\s+', '', value.translate(str.maketrans({'÷': '/', '×': '*'})))

    if formula_key(row['formula']) in {formula_key(old['formula']) for old in rows}:
        raise ValueError('kpi_collision_reused_measure')
    index = next(i for i, old in enumerate(rows) if old['row_num'] == row['row_num'])
    line = _lines(plan.source[original.start:original.end])[index + 2]
    start, end = original.start + line.start, original.start + line.end
    tail = plan.source[start:end]
    newline = tail[len(tail.rstrip('\r\n')):]
    values = [''] * len(indices)
    for key, column in zip(schema_keys('kpi_main'), indices):
        values[column] = row[key].replace('|', r'\|')
    patched = plan.source[:start] + '| ' + ' | '.join(values) + ' |' + newline + plan.source[end:]
    if not section_meets_provider_contract('kpis', patched, lang):
        raise ValueError('kpi_collision_corrected_contract_invalid')
    return patched
