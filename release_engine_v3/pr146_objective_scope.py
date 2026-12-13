"""Repair missing objective measurement scope without replacing source targets."""

from dataclasses import dataclass
import json
import re

from release_engine_v3.document_quality_spec import (
    MAX_SO_OBJECTIVES, _objective_family, _so_target_has_scope,
)
from release_engine_v3.pr146_confidence_evidence import strategy_cell_is_placeholder
from release_engine_v3.pr146_coverage_delta import _markdown_row, _read

_MIN_SCOPE_ARABIC_WORDS = 4
_THRESHOLD = re.compile(r"\d|%|≤|≥|<|>|sla", re.I)


@dataclass(frozen=True)
class ObjectiveScopePlan:
    source: str
    scope_ids: tuple
    awareness_id: str | None
    supporting_id: str | None
    proposal_ids: tuple = ()


def plan_objective_scope(source, codes, min_rows):
    allowed = {'so_required_family_missing:awareness_training',
               'so_target_without_scope', 'so_target_percent_only'}
    defects = set(codes)
    if not defects or defects - allowed or not defects & {
            'so_target_without_scope', 'so_target_percent_only'}:
        return None
    try:
        _, _, rows = _read(source, 'strategic_objectives')
    except ValueError:
        return None
    if not min_rows <= len(rows) <= MAX_SO_OBJECTIVES:
        return None
    awareness_id = supporting_id = None
    if 'so_required_family_missing:awareness_training' in defects:
        awareness_id = str(max(int(row['row_num']) for row in rows) + 1)
        if len(rows) == MAX_SO_OBJECTIVES:
            # With the seven named outcomes already present, only one
            # unclassified proposal can occupy the eighth slot. Preserve
            # it verbatim as a supporting proposal, not as awareness.
            unclassified = [r['row_num'] for r in rows if _objective_family(r['objective']) is None]
            if len(unclassified) != 1:
                return None
            supporting_id = unclassified[0]
    scopes = tuple(r['row_num'] for r in rows if r['row_num'] != supporting_id
                   and (not _so_target_has_scope(r['target'], r['timeframe'])
                        or (r['target'].endswith('%') and len(re.findall(
                            r'[\u0621-\u064a]+', r['target'])) < 3)))
    if not scopes and not awareness_id:
        return None
    proposals = tuple(r["row_num"] for r in rows if r["row_num"] in scopes
                      and not _THRESHOLD.search(r["target"]))
    return ObjectiveScopePlan(source, scopes, awareness_id, supporting_id, proposals)


def objective_scope_prompt(plan, context, defects):
    _, _, rows = _read(plan.source, 'strategic_objectives')
    response = {'scopes': [{'id': i, 'scope': '…',
                            'proposed_measure': '…' if i in plan.proposal_ids else None}
                           for i in plan.scope_ids],
                'awareness': ({'id': plan.awareness_id, 'objective': '…', 'target': '…',
                              'rationale': '…', 'timeframe': '…'} if plan.awareness_id else None)}
    return ('PR146_BOUNDED_OBJECTIVE_SCOPE\n'
            'أعد كائن JSON وحده بالمفاتيح المحددة. لكل مستهدف ناقص، اقترح نطاقاً قابلاً للقياس ومحدداً '
            'يصف مجموعة القياس أو الدليل المطلوب لهذا الهدف نفسه، استناداً إلى السياق والصف الأصلي. '
            f'اكتب في الحقل scope ما لا يقل عن {_MIN_SCOPE_ARABIC_WORDS} كلمات عربية '
            'تسمّي المجموعة أو السجل المرتبط بالهدف، دون أي أرقام أو نسب أو آجال جديدة. '
            'أعد عنصراً واحداً لكل معرّف مطلوب فقط، وانسخ الحقل id كسلسلة JSON نصية دون تغيير أو تكرار. '
            'لا تعد كتابة المستهدف الأصلي؛ سيظل نصه وقيمته دون تغيير. '
            'لا تدّع نتائج أو تبنياً غير مذكور. إذا طُلب هدف توعية، فاكتب هدفاً مستقلاً للتوعية والتدريب الأمني '
            'يتضمن مستهدفاً رقمياً مقترحاً يحدد صراحة من يُقاس ومبرراً ومدة. '
            'لا تعِد كتابة أي صف موجود أو تستبدله.\n'
            'استخدم المفاتيح id وscope وproposed_measure في كل عنصر. '
            'اكتب null في proposed_measure إذا كان للصف مستهدف قابل للقياس؛ لا تستبدله. '
            'للمعرّفات المطلوبة أدناه وحدها، اكتب وصفاً عربياً قابلاً للتحقق يتضمن الرقم وما يُقاس '
            'ووحدته واتجاه حده عند الحاجة، وليس رقماً منفرداً أو ادعاء تنفيذ أو التزام تنظيمي. '
            'أبقِ حقل scope دون أرقام. لا تغيّر الإطار الزمني.\n'
            'معرّفات مقياس القبول المطلوبة: ' + json.dumps(plan.proposal_ids) + '\n' +
            'شكل الرد: ' + json.dumps(response, ensure_ascii=False)
            + '\nالصفوف الحالية للقراءة فقط: ' + json.dumps(rows, ensure_ascii=False)
            + '\nالسياق: ' + context + '\nسبب الاستكمال: ' + defects)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('objective_scope_duplicate_field')
        result[key] = value
    return result


def _plain(text):
    return (isinstance(text, str) and 1 <= len(text.strip()) <= 400
            and not re.search(r'[|<>\r\n`\u202a-\u202e\u2066-\u2069]', text)
            and not strategy_cell_is_placeholder(text))


def merge_objective_scope(plan, response):
    try:
        fenced = re.fullmatch(r'```(?:json)?\s*(.*?)\s*```', response.strip(), re.I | re.S)
        reply = json.loads(fenced[1] if fenced else response, object_pairs_hook=_unique_object)
    except (ValueError, TypeError) as exc:
        raise ValueError('objective_scope_response_invalid') from exc
    if not isinstance(reply, dict) or set(reply) != {'scopes', 'awareness'} or not isinstance(reply['scopes'], list):
        raise ValueError('objective_scope_response_shape')
    scope_by_id = {}
    for item in reply['scopes']:
        if not isinstance(item, dict) or not {'id', 'scope'} <= set(item):
            raise ValueError('objective_scope_row_shape')
        key, scope = item['id'], item['scope']
        if not isinstance(key, str):
            raise ValueError('objective_scope_row_invalid:id_not_string')
        if key not in plan.scope_ids:
            raise ValueError('objective_scope_row_invalid:id_not_requested')
        if key in scope_by_id:
            raise ValueError('objective_scope_row_invalid:id_duplicate')
        if not _plain(scope):
            raise ValueError('objective_scope_row_invalid:scope_text')
        if re.search(r'\d|[%٪≤≥]', scope):
            raise ValueError('objective_scope_row_invalid:scope_new_figure')
        if len(re.findall(r'[\u0621-\u064a]+', scope)) < _MIN_SCOPE_ARABIC_WORDS:
            raise ValueError('objective_scope_row_invalid:scope_arabic_word_floor')
        expects_proposal = key in plan.proposal_ids
        if set(item) - {'id', 'scope', 'proposed_measure'}:
            raise ValueError('objective_scope_row_invalid:unknown_field')
        measure = item.get('proposed_measure')
        if expects_proposal:
            if 'proposed_measure' not in item:
                raise ValueError('objective_scope_row_invalid:measure_missing')
            if measure is None:
                raise ValueError('objective_scope_row_invalid:measure_null')
            if (not _plain(measure) or not re.search(r'\d', measure)
                    or len(re.findall(r'[\u0621-\u064a]+', measure)) < 3
                    or not _so_target_has_scope(measure + ' ' + scope)):
                raise ValueError('objective_scope_row_invalid:measure_unverifiable')
        elif measure is not None and not _plain(measure):
            raise ValueError('objective_scope_row_invalid:measure_outside_scope')
        # Never store a proposed measure for an originally numeric target,
        # even if a provider populated the optional slot; keep its scope only.
        scope_by_id[key] = (scope.strip(), measure.strip() if expects_proposal else None)
    if set(scope_by_id) != set(plan.scope_ids):
        raise ValueError('objective_scope_unresolved')
    awareness = reply['awareness']
    keys = ('objective', 'target', 'rationale', 'timeframe')
    if plan.awareness_id:
        if (not isinstance(awareness, dict) or set(awareness) != {'id', *keys}
                or awareness['id'] != plan.awareness_id
                or not all(_plain(awareness[k]) for k in keys)
                or _objective_family(awareness['objective']) != 'awareness_or_resilience'
                or not _so_target_has_scope(awareness['target'], awareness['timeframe'])):
            raise ValueError('objective_scope_awareness_invalid')
    elif awareness is not None:
        raise ValueError('objective_scope_awareness_unrequested')

    text = plan.source
    table, indices, rows = _read(text, 'strategic_objectives')
    raw = text[table.start:table.end].splitlines(keepends=True)
    merged = raw[:2]
    supporting = None
    for row, line in zip(rows, raw[2:], strict=True):
        number = row['row_num']
        if number == plan.supporting_id:
            supporting = row
            continue
        if number in scope_by_id:
            scope, measure = scope_by_id[number]
            row['target'] += ' (' + scope + ')'
            if measure:
                row['target'] += '؛ مقياس قبول مقترح: ' + measure
            if not _so_target_has_scope(row['target'], row['timeframe']):
                raise ValueError('objective_scope_row_invalid:target_still_unscoped')
            line = _markdown_row(row, indices) + '\n'
        merged.append(line)
    if plan.awareness_id:
        new = {'row_num': plan.awareness_id, **{key: awareness[key].strip() for key in keys}}
        if not merged[-1].endswith(('\r', '\n')):
            merged[-1] += '\n'
        merged.append(_markdown_row(new, indices) + '\n')
    body = ''.join(merged).rstrip('\r\n')
    if supporting:
        # These labels are schema, not generated recommendations. Every
        # original value survives, including the original proposal's target.
        body += ('\n\n### مقترح داعم للأهداف الاستراتيجية\n\n'
                 + '\n\n'.join(label + ': ' + supporting[key] for label, key in (
                     ('المقترح', 'objective'), ('المستهدف الوارد', 'target'),
                     ('المبرر', 'rationale'), ('الإطار الزمني', 'timeframe'))))
    return text[:table.start] + body + '\n' + text[table.end:]
