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


@dataclass(frozen=True)
class RepeatedMeasureRepair:
    source: str
    replaceable: tuple[str, ...]
    protected: tuple[str, ...]
    missing_families: tuple[str, ...]


def plan_repeated_measure_repair(source, codes, lang='ar'):
    """Plan a last, bounded repair of fresh KPI rows before their guides exist."""
    from release_engine.kpi_model import _duplicate_kpi_families_from_rows
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    # This fallback intentionally has no authority over persisted or partial
    # sources, guides, or unrelated semantic defects.
    supported = {'awareness_phishing', 'incident_response_mttr'}
    codes = set(codes)
    families = {code.split(':', 1)[1] for code in codes if code.startswith('kpi_duplicate_family:')}
    if not families or not families <= supported:
        return None
    if codes != {'kpi_duplicate_metric_labels'} | {'kpi_duplicate_family:' + f for f in families}:
        return None
    if set(provider_section_contract_defects('kpis', source, lang)) != codes:
        return None
    try:
        table, _, rows = _read(source, 'kpi_main')
    except ValueError:
        return None
    if (len(_tables(_lines(source))) != 1 or source[table.end:].strip()
            or len(source[:table.start].strip().splitlines()) != 1
            or not source[:table.start].strip().startswith('## ')):
        return None
    cells = _kpi_inspection_cells([(None, row) for row in rows])
    # Use the same overlap classifier as admission, not merely a family name.
    # Preserve already distinct measures (for example training completion vs
    # reporting simulated phishing across an explicitly different population).
    retained, replace = [], []
    for i, row in enumerate(rows):
        collides = False
        for j in retained:
            overlap, _ = _duplicate_kpi_families_from_rows([cells[j], cells[i]])
            same_label = row['indicator'] == rows[j]['indicator']
            if (overlap or same_label) and not set(overlap) <= supported:
                return None
            if same_label and not (overlap or _family(row) in supported):
                return None
            collides |= bool(overlap or same_label)
        (replace if collides else retained).append(i)
    if not 1 <= len(replace) <= 2:
        return None
    covered = {_family(rows[i]) for i in retained}
    missing = tuple(family for family in REQUIRED_KPI_FAMILIES if family not in covered)
    if len(missing) > len(replace):
        return None
    return RepeatedMeasureRepair(source, tuple(rows[i]['row_num'] for i in replace),
                                 tuple(rows[i]['row_num'] for i in retained), missing)


def repeated_measure_prompt(plan, context):
    missing = '، '.join(_KPI_FAMILY_LABELS_AR[f] for f in plan.missing_families) or 'لا توجد'
    return (
        'PR146_KPI_REPEATED_MEASURE_REPAIR\n'
        'أعد صياغة الصفوف المحددة فقط. اعتبر بقية الجدول مقبولاً ولا تُعد إرساله. '
        'لا يكفي تغيير الاسم أو المستهدف: يجب أن يقيس كل صف نتيجة مختلفة بصيغة واضحة ومصدر مناسب. '
        'قياس إتمام التدريب بين المكلفين به ليس قياس الإبلاغ عن رسائل المحاكاة بين من استلموها؛ '
        'لا تستخدم المثال إلا إذا انطبق على احتياج الجهة وأدلتها، ولا تفترض وجود سجل لم يذكره المستخدم. '
        'ميّز أيضًا زمن الاستجابة عن نتائج مستقلة مثل الالتزام بمهلة احتواء الحوادث. '
        'غطِّ العائلات الناقصة أولاً، وحافظ على نطاق الأطر والأهداف والحقائق المؤكدة. '
        'بيّن أن المستهدف مقترح عند غياب اعتماد. أعد رأس الجدول وفاصله والصفوف المطلوبة فقط، بلا شرح أو أدلة.\n'
        'معرفات الصفوف المطلوبة: ' + '، '.join(plan.replaceable) + '\n'
        'العائلات الناقصة: ' + missing + '\n'
        + provider_section_header('kpis') + '\n|---|---|---|---|---|---|---|---|\n'
        + '<case_context>\n' + json.dumps(context, ensure_ascii=False, default=str) + '\n</case_context>\n'
        + '<proposed_table>\n' + plan.source + '\n</proposed_table>'
    )


def apply_repeated_measure_repair(plan, reply, lang='ar'):
    original, indices, rows = _read(plan.source, 'kpi_main')
    table, _, proposed = _read(reply, 'kpi_main')
    by_id = {row['row_num']: row for row in proposed}
    if (len(_tables(_lines(reply))) != 1 or reply[:table.start].strip()
            or reply[table.end:].strip() or set(by_id) != set(plan.replaceable)):
        raise ValueError('kpi_repeated_repair_wrong_rows')

    def formula_key(value):
        clean = ''.join(c for c in unicodedata.normalize('NFKC', value).casefold()
                        if unicodedata.category(c) not in ('Mn', 'Cf'))
        return re.sub(r'\s+', '', clean.translate(str.maketrans({'÷': '/', '×': '*'})))

    old_formulas = {formula_key(row['formula']) for row in rows}
    proposed_formulas = {formula_key(row['formula']) for row in proposed}
    if (old_formulas & proposed_formulas or len(proposed_formulas) != len(proposed)
            or any(len(value) > 1400 or re.search(r'<[!/A-Za-z]', value)
                   for row in proposed for value in row.values())):
        raise ValueError('kpi_repeated_repair_reused_or_invalid_measure')
    if not set(plan.missing_families) <= {_family(row) for row in proposed}:
        raise ValueError('kpi_repeated_repair_missing_coverage')

    source_lines = _lines(plan.source[original.start:original.end])
    patches = []
    for i, old in enumerate(rows):
        row = by_id.get(old['row_num'])
        if row is None:
            continue
        line = source_lines[i + 2]
        start, end = original.start + line.start, original.start + line.end
        tail = plan.source[start:end]
        newline = tail[len(tail.rstrip('\r\n')):]
        values = [''] * len(indices)
        for key, col in zip(schema_keys('kpi_main'), indices):
            values[col] = row[key].replace('|', r'\|')
        patches.append((start, end, '| ' + ' | '.join(values) + ' |' + newline))
    patched = plan.source
    for start, end, body in reversed(patches):
        patched = patched[:start] + body + patched[end:]
    if not section_meets_provider_contract('kpis', patched, lang):
        raise ValueError('kpi_repeated_repair_contract_invalid')
    return patched
