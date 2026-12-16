"""Preserve documented gap findings and resolve only individually bound source slots."""
import re
from collections import Counter

from release_engine_v3.pr146_environment_placeholders import (
    _UNSPECIFIED, _usable_fact, _word_key, cell_spans, environment_placeholders,
    _UNVERIFIED_ACTION_PREFIX, verification_actions, verification_prompt,
)
from release_engine_v3.pr146_gap_guides import _GUIDE_AR, _lines, _schema_indices
from release_engine_v3.rel32_table_schema_binding import REL32_TABLE_SCHEMAS

# An observation must say what is unknown and where or why that was established.
_SOURCE_NOUN = (r'(?:ال)?(?:سجل|سجلات|عقد|عقود|وثيق|وثائق|محضر|عينة|عينات|تقرير|تقارير|'
                r'ادلة|دليل|مصفوفة|مستند|ملف|تقييم|مقابلة|سياسة|اتفاقية)')
_PROVENANCE = re.compile(
    r'(?:في|وفق|بحسب|ضمن|بمراجعة|بالرجوع الى) ' + _SOURCE_NOUN
    + r'|(?:لم (?:يتضمن|يقدم|تقدم|يوثق|توثق|تظهر|يظهر|يتوفر|تتوفر|يتسن)|'
    r'لا (?:يوجد|توجد|يتضمن|تتضمن|تتوفر)|لغياب|لعدم) [^.!؟؛]{0,100}' + _SOURCE_NOUN
    + r'|(?:in|from|according to) (?:the |an? )?(?:reviewed |sampled )?'
    r'(?:register|assessment|contract|record|audit|sample)', re.I)
# These are words describing the extent/duration of an identified item, not an
# absent cell value (e.g. privileges with no defined lifetime).
_QUALIFIED = re.compile(r'^\s+(?:المدة|المده|النطاق|الصلاحية|الزمن|المعالم)(?=\W|$)')
_GENERIC_WORDS = set('فجوة فجوات عدم غياب ضعف قصور نقص دعم خطة عملية عمليات تقييم مستوى ادارة بيانات'.split())
_REQUIRED_SUBJECT = re.compile(
    r'(?:مستوي النضج(?: الحالي| المستهدف)?|خط الاساس|(?:الرقم|القيمة|النسبة|المؤشر|الهدف) المستهدف'
    r'|(?:الموعد|التاريخ|الميزانية|الدليل|المهلة)(?: النهائي| الزمني| المطلوب| المعتمد)?'
    r'|(?:اسم|هوية) (?:المالك|المسؤول)|المالك المسؤول'
    r'|(?:target (?:value|number|date)|maturity level|baseline|deadline|required evidence))$', re.I)
_REQUIRED_ROW = re.compile(r'^(?:المالك|المسؤول|مالك العملية|المالك المسؤول|الميزانية|الميزانيه'
                           r'|(?:عدد|رقم|نسبة|مدة|تاريخ) .+|اسم الدليل|مالك التنفيذ|owner|due date)$', re.I)
_STRIP = ' \t*_\x60«»()!؟.،,:：'


def _documented_observation(unit, marker, field):
    if field not in ('prose', 'description', 'status', 'action', 'gap'):
        return False
    left, right = unit[:marker.start()], unit[marker.end():]
    if (not left.strip(_STRIP) or (left.rstrip().endswith('[') and right.lstrip().startswith(']'))
            or re.search(r'[:：][\s*\x60«»]*$', left)
            or marker[0].casefold() in ('tbd', 'todo')):
        return False
    # An unrelated source cited in another sentence cannot substantiate this clause.
    left = re.split(r'[.!؟؛;]', left)[-1]
    right = re.split(r'[.!؟؛;]', right, maxsplit=1)[0]
    if not left.strip(_STRIP) or _REQUIRED_SUBJECT.search(_word_key(left.strip()).casefold()):
        return False
    normal = _word_key(left + marker[0] + right)
    if (_QUALIFIED.match(_word_key(right))
            and re.search(r'(?:صلاحيات|امتيازات|اذونات|اثر|تاثير|نفاذ|وصول)(?:\s+\w+){0,2}\s*$', _word_key(left))):
        return True
    return len(re.findall(r'\w+', normal)) >= 7 and bool(_PROVENANCE.search(normal))


# A bounded generic status note is not a missing owner, metric, date,
# regulatory reference, or evidence field. Retain every other clause.
_STATUS_SUBJECT = re.compile(
    r'(?:الحالة(?: الحالية)?|حالة التحقق|الوضع الحالي|حالة التنفيذ|حالة التطبيق'
    r'|التفاصيل(?: الحالية)?|current status|verification status|details)', re.I)
_STATUS_SEPARATOR = re.compile(r'[.!؟؛;]')
_STATUS_DEPENDENT_CLAUSE = re.compile(r'^\s*(?:لان|اذ|حيث|بسبب|لعدم|لغياب|نظرا)\b')
_STATUS_WRAPPERS = (('(', ')'), ('[', ']'), ('«', '»'), ('**', '**'), ('__', '__'))


def _description_status_span(unit, token):
    """Bind only one complete clause or a balanced, standalone wrapped note."""
    if token[0].casefold() in ('tbd', 'todo'):
        return None
    start = 0
    for sep in _STATUS_SEPARATOR.finditer(unit, 0, token.start()):
        start = sep.end()
    end = next((sep.start() for sep in _STATUS_SEPARATOR.finditer(unit, token.end())), len(unit))
    # A dependent justification belongs to the original statement, not to a
    # new proposed action. Keep it out of the editable set.
    if _STATUS_DEPENDENT_CLAUSE.match(_word_key(unit[end + 1:])):
        return None
    left, right = unit[start:token.start()], unit[token.end():end]
    begin = start + len(left) - len(left.lstrip(' \t'))
    label = left.strip(' \t')
    tail = right.strip(' \t')
    for opener, closer in _STATUS_WRAPPERS:
        if label.startswith(opener) and tail == closer:
            begin += len(opener)
            raw_label = unit[begin:token.start()]
            begin += len(raw_label) - len(raw_label.lstrip(' \t'))
            label = raw_label.strip()
            tail = ''
            break
    if tail or not _STATUS_SUBJECT.fullmatch(_word_key(label.removesuffix(':').removesuffix('：').strip())):
        return None
    # Keep the wrappers, whitespace, sentence boundaries and any neighboring facts.
    return begin, token.end()


def _ordinal(value):
    value = value.strip()
    return value if re.fullmatch(r'\d{1,4}', value) and int(value) > 0 else ''


def _source_units(source):
    lines = _lines(source)
    table = None
    guide = None
    for i, line in enumerate(lines):
        raw = line.text
        spans = cell_spans(raw)
        if not spans:
            table = None
            heading = re.match(r'^\s*(#{1,6})\s+(.+?)\s*$', raw)
            if heading:
                title = _GUIDE_AR.fullmatch(heading[2])
                guide = (_ordinal(title[1]), title[2].strip()) if title else None
            yield raw, line.start, {'field': 'unbound' if heading else 'prose'}
            continue
        cells = [raw[a:b].strip().replace(r'\|', '|') for a, b in spans]
        if i + 1 < len(lines):
            separator = lines[i + 1].text
            delims = cell_spans(separator)
            if len(delims) == len(spans) and all(
                    re.fullmatch(r':?-{3,}:?', separator[a:b].strip()) for a, b in delims):
                table = None
                for schema in ('gap_main', 'gap_action'):
                    indices = _schema_indices(tuple(cells), schema, existing=True)
                    if indices is not None:
                        table = (schema, indices, cells, i + 2)
                        break
        if not table or i < table[3] or len(cells) != len(table[2]):
            yield raw, line.start, {'field': 'unbound'}
            continue
        schema, indices, headers, _ = table
        row = [cells[k] for k in indices]
        gap_id = _ordinal(row[0]) if schema == 'gap_main' else guide[0] if guide else ''
        name = row[1] if schema == 'gap_main' else guide[1] if guide else ''
        step = _ordinal(row[0]) if schema == 'gap_action' else ''
        for spec, index in zip(REL32_TABLE_SCHEMAS[schema]['columns'], indices):
            start, end = spans[index]
            yield raw[start:end], line.start + start, {
                'field': spec['key'], 'schema': schema, 'gap_id': gap_id, 'step': step,
                'row_label': name, 'row_number': step or gap_id, 'label': headers[index],
                'row_values': [{'label': headers[j], 'value': value} for j, value in enumerate(cells)
                               if j not in (index, indices[0]) and _usable_fact(value)]}


def gap_markers(source):
    if not _UNSPECIFIED.search(source or ''):
        return []
    # The shared scanner handles decoratively wrapped and explicitly labelled
    # slots. Gap-specific fields particularly distinguish observations from owners.
    exact = {s['start']: s for s in environment_placeholders(source)}
    result, names, step_ids = [], Counter(), Counter()
    for unit, offset, loc in _source_units(source):
        field = loc['field']
        if field == 'gap':
            names[(loc['gap_id'], loc['row_label'])] += 1
        if field == 'step':
            step_ids[(loc['gap_id'], loc['step'])] += 1
        for token in _UNSPECIFIED.finditer(unit):
            start = offset + token.start()
            slot = exact.get(start)
            status_span = (_description_status_span(unit, token)
                           if field == 'description' and loc.get('schema') == 'gap_main' else None)
            if status_span is None and not slot and _documented_observation(unit, token, field):
                continue
            is_bare = unit.strip(_STRIP) == token[0]
            editable = bool((is_bare or status_span is not None)
                            and field in ('description', 'action') and loc.get('gap_id')
                            and _usable_fact(loc.get('row_label'))
                            and not _REQUIRED_ROW.fullmatch(_word_key(loc['row_label']).strip())
                            and not _REQUIRED_SUBJECT.fullmatch(_word_key(loc['row_label']).strip())
                            and (field != 'action' or loc.get('step')))
            kind = ('bare_cell' if is_bare else 'description_status_note' if status_span
                    else 'labelled_slot' if slot else 'unbound_marker')
            start, end = status_span if status_span is not None else token.span()
            reason = None
            if not editable:
                if field not in ('description', 'action') or (
                        _REQUIRED_ROW.fullmatch(_word_key(loc.get('row_label', '')).strip()) or
                        _REQUIRED_SUBJECT.fullmatch(_word_key(loc.get('row_label', '')).strip())):
                    reason = 'required_value_field'
                elif not loc.get('gap_id') or (field == 'action' and not loc.get('step')):
                    reason = 'missing_row_identity'
                elif not _usable_fact(loc.get('row_label')):
                    reason = 'missing_row_subject'
                elif field == 'description' and _STATUS_DEPENDENT_CLAUSE.match(
                    _word_key(unit[token.end():].lstrip(' \t.!؟؛;'))
                ):
                    reason = 'dependent_status_clause'
                else:
                    reason = 'unbound_evidence_clause'
            result.append(dict(loc, id=len(result) + 1, start=offset + start, end=offset + end,
                               kind=kind, editable=editable, refusal_reason=reason))
    ids = Counter()
    for (gap_id, _), count in names.items():
        ids[gap_id] += count
    for slot in result:
        if slot['editable']:
            key = slot['gap_id'], slot['row_label']
            slot['editable'] = (names[key] == ids[key[0]] == 1 and
                                (slot['field'] != 'action' or step_ids[(key[0], slot['step'])] == 1))
            if not slot['editable']:
                slot['refusal_reason'] = 'ambiguous_row_identity'
    return result


def bind_reported_coverage_questions(source, slots, reported_controls):
    """Permit one narrow intake recovery; never convert a finding into a question.

    Only a whole description saying that coverage or effectiveness is unspecified is replaceable,
    and only on a uniquely identified row already marked for that exact check.
    The chosen control must be directly reported; guide text and model prose are
    not evidence. Other markers still fail the independent placeholder gate.
    """
    if not isinstance(reported_controls, (list, tuple)):
        return slots

    def normalized(value):
        return ' '.join(_word_key(value).replace('ـ', '').split())

    controls = {normalized(v): v for v in reported_controls
                if isinstance(v, str) and 2 <= len(v.strip()) <= 80
                and re.fullmatch(r'[\u0621-\u065f\u0671 ]+', v.strip())}
    if not controls:
        return slots
    fields, name_count, row_count = {}, Counter(), Counter()
    for unit, offset, loc in _source_units(source):
        if loc.get('schema') != 'gap_main':
            continue
        row_id, name = loc['gap_id'], loc['row_label']
        if loc['field'] == 'gap':
            name_count[normalized(name)] += 1
            row_count[row_id] += 1
        fields.setdefault((row_id, name), {})[loc['field']] = (unit, offset)

    result = []
    for slot in slots:
        replacement = slot
        row_id, name = slot.get('gap_id'), slot.get('row_label')
        if (slot.get('schema') == 'gap_main' and slot['field'] == 'description'
                and slot['kind'] == 'unbound_marker' and not slot['editable'] and row_id and name
                and slot.get('refusal_reason') == 'unbound_evidence_clause'
                and row_count[row_id] == name_count[normalized(name)] == 1):
            row = fields[(row_id, name)]
            description, start = row['description']
            status = normalized(row.get('status', ('', 0))[0].strip())
            phrase = description.strip().removesuffix('.').rstrip()
            dimensions = {'نطاق التغطية': r'(?:نطاق )?تغطية', 'الفعالية': r'فعالية'}
            for dimension, pattern in dimensions.items():
                match = re.fullmatch(pattern + r' (.{2,80}) غير محدد(?:ة)?', normalized(phrase))
                if not match:
                    continue
                topic = match[1]
                # Existing compound coverage titles are retained, but an
                # effectiveness question must not drift to a different measure.
                tail = r'(?: (?:و|في |ل).+)?' if dimension == 'نطاق التغطية' else ''
                name_match = re.fullmatch(
                    r'التحقق من ' + pattern + ' ' + re.escape(topic) + tail, normalized(name))
                if topic in controls and name_match and status == 'بحاجة الي تحقق':
                    begin = start + len(description) - len(description.lstrip())
                    replacement = dict(slot, start=begin, end=begin + len(phrase), editable=True,
                                       kind='reported_coverage_question', refusal_reason=None,
                                       reported_control=controls[topic], verification_dimension=dimension)
                break
        result.append(replacement)
    return result


def gaps_verification_prompt(slots):
    return verification_prompt(slots).replace(
        '\nENVIRONMENT_PLACEHOLDERS_JSON:\n',
        ' اربط الإجراء بفجوة الصف نفسه واقتبس مصطلحاً مميزاً من اسم الفجوة. '
        'قدّم خطوة تحقق مقترحة فقط؛ إذا كان موضوع الصف فعالية ضابط فاذكر فعاليته صراحةً '
        'ولا تستبدلها بالتغطية.\nGAP_PLACEHOLDERS_JSON:\n', 1)


def log_gap_markers(slots, *, stage='final_gate'):
    for slot in slots:
        print(f"[GAP-SOURCE-MARKER] gap={slot.get('gap_id') or '-'} step={slot.get('step') or '-'} "
              f"field={slot['field']} kind={slot['kind']} stage={stage} "
              f"reason={slot.get('refusal_reason') or '-'}", flush=True)


def apply_gap_actions(source, slots, raw):
    # Shared admission restricts IDs, assertions, numbers, names and action vocabulary.
    try:
        replacements = verification_actions(raw, slots)
    except ValueError as exc:
        raise ValueError(str(exc).replace('environment_placeholder', 'gap_placeholder')) from None

    def terms(text):
        return {_word_key(word).removeprefix('ال') for word in re.findall(r'\w+', text)
                if len(word) >= 3} - _GENERIC_WORDS

    result = source
    for slot in reversed(slots):
        value = replacements[slot['id']]
        action = value.removeprefix(_UNVERIFIED_ACTION_PREFIX)
        if not terms(action) & terms(slot['row_label']):
            raise ValueError('gap_placeholder_action_not_bound_to_subject')
        if slot.get('kind') == 'reported_coverage_question':
            if not terms(slot['reported_control']) <= terms(action):
                raise ValueError('gap_placeholder_action_not_bound_to_reported_control')
            if (slot.get('verification_dimension') == 'الفعالية'
                    and not {'فعالية', 'فاعلية'} & terms(action)):
                raise ValueError('gap_placeholder_action_not_bound_to_dimension')
            # The existing row status already conveys uncertainty. Supply a
            # proposed evidence check, not a new current-state assertion.
            value = 'إجراء تحقق مقترح: ' + action
        elif slot['field'] == 'action':
            value = 'إجراء تحقق مقترح: ' + action
        result = result[:slot['start']] + value + result[slot['end']:]
    return result
