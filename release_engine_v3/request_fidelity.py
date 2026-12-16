"""Narrow, deterministic acceptance checks for explicit strategy inputs.

This is a guard, not a content author and not a legal applicability engine.
"""
import re
import unicodedata

_NCA = {
    'ecc': r'essential cybersecurity controls|الضوابط الأساسية للأمن السيبراني',
    'dcc': r'data cybersecurity controls|ضوابط الأمن السيبراني للبيانات',
    'ccc': r'cloud cybersecurity controls|ضوابط الأمن السيبراني (?:السحابي|للحوسبة السحابية)',
    'cscc': r'critical systems cybersecurity controls|ضوابط الأمن السيبراني للأنظمة الحساسة',
    'tcc': r'telework cybersecurity controls|ضوابط الأمن السيبراني للعمل عن بعد',
}
_PATTERNS = {
    'nca_' + key: re.compile(r'(?<![\w])(?:NCA[ _-]*)?' + key
                            + r'(?![\w])|(?:' + names + r')', re.I)
    for key, names in _NCA.items()
}
_OTHER_REFERENCES = {
    'pdpl': re.compile(r'(?<!\w)PDPL(?!\w)|نظام حماية البيانات الشخصية|Personal Data Protection Law', re.I),
    'sama_csf': re.compile(r'(?<!\w)SAMA[ _-]+CSF(?!\w)|إطار الأمن السيبراني لمؤسسة النقد', re.I),
    'iso_27001': re.compile(r'(?:ISO(?:[ /_-]+IEC)?|آيزو)[ _-]*27001(?!\d)', re.I),
    'nist_csf': re.compile(r'(?<!\w)NIST[ _-]+CSF(?!\w)|NIST Cybersecurity Framework', re.I),
}
_ENCRYPT = re.compile(r'تشفير|مشف[رّ]+|encrypt', re.I)
_CRITICAL_SYSTEMS = re.compile(r'الأنظمة الحرجة|الانظمة الحرجة|critical systems', re.I)
_REGISTER = re.compile(r'سجل الأصول|سجل الاصول|asset register|\bINV-[A-Z0-9-]+\b', re.I)
_NEXT_QUARTER = re.compile(r'الربع (?:القادم|المقبل)|next quarter', re.I)
_NUMBER = re.compile(r'(?<![\d.,])([0-9]{1,3}(?:[.,][0-9]{1,2})?)\s*[%٪]')
_TARGET_LINE = re.compile(r'^\s*(?:(?:ال)?مستهدف[^:\n]{0,45}|target[^:\n]{0,40})\s*[:：]', re.I)


def _clean(value):
    value = unicodedata.normalize('NFKC', str(value or ''))
    value = ''.join(str(unicodedata.decimal(ch)) if ch.isdecimal() else ch for ch in value)
    return value.replace('٫', '.')


def _recognized(values, patterns):
    if isinstance(values, (list, tuple, set)):
        values = ' '.join(str(x) for x in values)
    text = _clean(values)
    return {key for key, pattern in patterns.items() if pattern.search(text)}


def nca_frameworks(values):
    return _recognized(values, _PATTERNS)


def regulatory_references(values):
    return _recognized(values, {**_PATTERNS, **_OTHER_REFERENCES})


def explicit_encryption_target(data):
    """Bind only the known scoped metric; no inference from generic percentages."""
    for field in ('challenges', 'purpose', 'requirements'):
        value = data.get(field)
        if isinstance(value, (list, tuple)):
            value = '\n'.join(item for item in value if isinstance(item, str))
        if not isinstance(value, str):
            continue
        for line in _clean(value).splitlines():
            if not (_TARGET_LINE.match(line) and _ENCRYPT.search(line)
                    and _CRITICAL_SYSTEMS.search(line) and _REGISTER.search(line)
                    and _NEXT_QUARTER.search(line)):
                continue
            matches = _NUMBER.findall(line)
            if len(matches) == 1:
                return matches[0].replace(',', '.'), line.strip()
    return None


def scope_prompt(data, lang):
    selected = sorted(regulatory_references(data.get('requested_frameworks')))
    scope = ''
    if selected:
        names = ', '.join(key.replace('_', ' ').upper() for key in selected)
        if lang == 'ar':
            scope = ('\n\nنطاق الأطر المختارة لهذا الطلب: ' + names
                     + '. لا تضف إطاراً غير مختار بوصفه التزاماً، ولا تفترض انطباقه. '
                     'إذا نقص دليل، صف التحقق المطلوب بدلاً من تأكيد فجوة أو امتثال.')
        else:
            scope = ('\n\nSelected frameworks for this request: ' + names
                     + '. Do not add unselected mandatory frameworks or assume applicability. '
                     'When evidence is missing, specify verification rather than asserting a gap or compliance.')
    target = explicit_encryption_target(data)
    if target:
        value, line = target
        if lang == 'ar':
            return scope + ('\n\nمدخل ملزم لهذا الطلب، وليس مثالاً: ' + line
                    + f'\nحافظ على {value}% وموعد نهاية الربع القادم في الهدف وخارطة الطريق؛ '
                    'وفي جدول المؤشرات اجعل له صفاً مستقلاً يقيس الأنظمة الحرجة المسجلة التي ثبت تشفيرها '
                    'من إجمالي الأنظمة الحرجة المسجلة، ومصدره سجل الأصول وأدلة الإعدادات. لا تستبدله بمؤشر امتثال عام.')
        return scope + ('\n\nBinding request input, not an example: ' + line
                + f'\nUse {value}% and the end of next quarter in the objective and roadmap. '
                'Give it a dedicated KPI: critical systems with evidenced encryption divided by all registered '
                'critical systems, sourced to the asset register and configuration evidence. Do not substitute a general compliance KPI.')
    return scope


def fidelity_errors(requested, data, sections, markdown=''):
    """Validate final content, not the label or an earlier AI response."""
    allowed = regulatory_references(requested)
    text = '\n'.join([markdown, *(v for k, v in sections.items()
                                 if isinstance(v, str) and not k.startswith('_'))])
    errors = ['request_framework_out_of_scope:' + key
              for key in sorted(regulatory_references(text) - allowed)] if allowed else []
    target = explicit_encryption_target(data)
    if not target:
        return errors
    value, _ = target

    def metric(line):
        return _ENCRYPT.search(line) and _CRITICAL_SYSTEMS.search(line)

    def target_matches(line):
        return {n.replace(',', '.') for n in _NUMBER.findall(line)} == {value}

    def rows(section):
        return [_clean(line) for line in str(sections.get(section) or '').splitlines()
                if line.lstrip().startswith('|')]

    if not any(metric(row) and target_matches(row) and _NEXT_QUARTER.search(row)
               for row in rows('vision')):
        errors.append('request_target_objective_unbound')
    if not any(metric(row) and _NEXT_QUARTER.search(row)
               for row in rows('roadmap')):
        errors.append('request_target_roadmap_unbound')
    # Canonical headings can have unrelated same-valued measures. Inspect
    # the actual KPI header and check target/formula/source on the same row.
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    _, kpis, _ = _canonicalize_provider_tables(
        str(sections.get('kpis') or ''), 'kpi_main', lang=data.get('language') or data.get('lang') or 'ar')
    def kpi_matches(row):
        formula = _clean(row.get('formula'))
        parts = re.split(r'[/÷]', formula, maxsplit=1)
        if len(parts) != 2:
            return False
        numerator, denominator = parts
        return bool(metric(_clean(row.get('indicator')) + ' ' + formula)
                    and target_matches(_clean(row.get('target')))
                    and _ENCRYPT.search(numerator) and _CRITICAL_SYSTEMS.search(denominator)
                    and _REGISTER.search(_clean(row.get('source'))))
    if not any(kpi_matches(row) for _, row in kpis):
        errors.append('request_target_kpi_unbound')
    return errors
