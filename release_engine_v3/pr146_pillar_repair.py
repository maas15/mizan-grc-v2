"""Source-preserving single-block repair for the Arabic CCC pillar contract."""

import json
import re
from itertools import permutations

from release_engine_v3.document_quality_spec import (
    MAX_PILLAR_INITIATIVES, MIN_PILLAR_DESC_WORDS, MIN_PILLAR_INITIATIVES,
    REQUIRED_PILLAR_TITLES, _cyber_pillar_title, _parse_pillar_initiative_rows, check_pillar_positive_model,
    missing_cyber_pillar_numbers,
)
from release_engine_v3.pr146_provider_contract import (
    provider_section_header, section_meets_provider_contract,
)

_HEAD = re.compile(r'^###[ \t]+[^\n]+', re.MULTILINE)
_NUMBER = re.compile(r'^###[ \t]+الركيزة(?: الاستراتيجية)?(?: رقم)?\s+([1-4١-٤۱-۴])\s*[:：.–—-]')


def third_pillar_repair_bounds(source):
    """Return an unambiguous replacement (or insertion) span before pillar four."""
    if missing_cyber_pillar_numbers(source) != [3]:
        return None
    if len(re.findall(r'^#{1,2}[ \t]+', source, re.MULTILINE)) > 1:
        return None
    heads = list(_HEAD.finditer(source))
    numbers = []
    for index, head in enumerate(heads):
        number = _NUMBER.match(head[0])
        if not number:
            return None
        ordinal = int(number[1])
        numbers.append(ordinal)
        if ordinal != 3:
            end = heads[index + 1].start() if index + 1 < len(heads) else len(source)
            if (_cyber_pillar_title(head[0]) != REQUIRED_PILLAR_TITLES[ordinal - 1]
                    or check_pillar_positive_model(source[head.start():end])):
                return None
    if numbers == [1, 2, 4]:
        return heads[2].start(), heads[2].start()
    if numbers == [1, 2, 3, 4]:
        return heads[2].start(), heads[3].start()
    return None


def third_pillar_prompt(source, context):
    return '\n'.join([
        'أكمل الركيزة الثالثة فقط ضمن قسم الركائز في استراتيجية الأمن السيبراني.',
        'أرجع كتلة Markdown واحدة بهذا العنوان: ### الركيزة 3: ' + REQUIRED_PILLAR_TITLES[2],
        'اكتب فقرة استشارية خاصة بالمنظمة قبل الجدول تربط إدارة الهوية والوصول بحماية البيانات '
        'وتشرح الأثر والقرار المطلوب، واربطها بضوابط ECC أو DCC المنطبقة.',
        f'قدّم بين {MIN_PILLAR_INITIATIVES} و{MAX_PILLAR_INITIATIVES} مبادرات فعلية لهذه الركيزة، '
        f'مع وصف لا يقل عن {MIN_PILLAR_DESC_WORDS} كلمات عربية '
        'ومخرج قابل للتحقق ومسؤول محدد لكل مبادرة. استخدم العنوان التالي للجدول:',
        provider_section_header('pillars'),
        'احفظ نصوص الفقرات الأصلية والصفوف السليمة في الركيزة الثالثة إن وجدت. '
        'الركائز الأخرى مراجع للسياق. لا تُعد إرسالها ولا تنقل مبادراتها إلى الركيزة الثالثة. '
        'حافظ على الحقائق الواردة ولا تعرض مقترحاً على أنه إجراء مطبق.',
        json.dumps(context, ensure_ascii=False, default=str),
        '<existing_section>', source, '</existing_section>',
    ])


def merge_third_pillar(source, bounds, response):
    """Accept one independently valid provider block and retain both adjacent slices."""
    heads = list(_HEAD.finditer(response))
    if (len(heads) != 1 or heads[0].start() != 0 or not _NUMBER.match(heads[0][0])
            or _cyber_pillar_title(heads[0][0]) != REQUIRED_PILLAR_TITLES[2]
            or re.search(r'^#{1,2}(?:[ \t]|$)', response, re.MULTILINE)):
        raise ValueError('pillar_3_response_shape_invalid')
    start, end = bounds
    before_body = source[start:end].partition('\n')[2]
    new_body = response.partition('\n')[2]
    original_prose = [line.strip() for line in before_body.splitlines()
                      if line.strip() and not line.lstrip().startswith('|')]
    new_prose = [line.strip() for line in new_body.splitlines() if not line.lstrip().startswith('|')]
    if any(line not in new_prose for line in original_prose):
        raise ValueError('pillar_3_source_narrative_changed')
    narrative = new_body.split('|', 1)[0].strip()
    if len(narrative) < 100:
        raise ValueError('pillar_3_narrative_incomplete')
    candidate = source[:start] + response.rstrip() + '\n\n' + source[end:]
    if not section_meets_provider_contract('pillars', candidate):
        raise ValueError('pillar_3_contract_incomplete')
    original_rows = _parse_pillar_initiative_rows(before_body)
    proposed = _parse_pillar_initiative_rows(new_body)
    sibling_rows = _parse_pillar_initiative_rows(source[:start] + source[end:])
    if any(row in sibling_rows and row not in original_rows for row in proposed):
        raise ValueError('pillar_3_copied_sibling_row')
    # The contract caps this block at five rows. Require a distinct proposal
    # for each source row while allowing its missing cells to be completed.
    partial_facts = [
        {key: value for key, value in row.items() if value not in ('', '—', '-')}
        for row in original_rows
    ]
    if not any(all(facts.items() <= row.items() for facts, row in zip(partial_facts, order))
               for order in permutations(proposed, len(partial_facts))):
        raise ValueError('pillar_3_source_rows_changed')
    return candidate
