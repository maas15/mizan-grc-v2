"""An initiative that no roadmap activity carries out gets a row of its own."""
from release_engine_v3 import written_strategy as ws

SECTIONS = {
    'pillars': '### الركيزة 1: الحوكمة\n\n| # | المبادرة | الوصف | المخرج المتوقع |\n'
               '|---|---|---|---|\n| 1 | إنشاء إدارة الامتثال | و | م |\n'
               '| 2 | إعداد سياسة الجودة | و | م |\n',
    'roadmap': '## 5. خارطة الطريق\n\n### المرحلة 1: التأسيس\n\n'
               '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
               '| 1 | تعيين مدير الامتثال | الإدارة | الأشهر 1-3 | قرار |\n\n'
               '### المرحلة 2: البناء\n\nنص.\n\n'
               '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
               '| 1 | خطة الاستمرارية | المدير | الأشهر 7-9 | خطة |\n'}


def test_the_missing_initiative_joins_its_phase():
    assert 'إعداد سياسة الجودة' in ws.schedule_prompt(SECTIONS, 'ar')
    out = ws.schedule(SECTIONS, '| رقم المبادرة | رقم المرحلة | المسؤول | الأشهر | المخرج |\n'
                      '|---|---|---|---|---|\n| ٢ | 1 | مدير الامتثال | ٣–٤ | سياسة معتمدة |', 'ar')
    assert out['roadmap'] == SECTIONS['roadmap'].replace(
        '| قرار |\n', '| قرار |\n| 2 | إعداد سياسة الجودة | مدير الامتثال | الأشهر 3-4 '
        '| سياسة معتمدة |\n')
    assert out['pillars'] == SECTIONS['pillars']


def test_nothing_else_is_added():
    for answer in ('لا يوجد', '', '| 9 | 1 | م | 3-4 | مخرج |', '| 2 | 5 | م | 3-4 | مخرج |',
                   '| 2 | 1 | م | 20-30 | مخرج |', '| 2 | 1 | — | 3-4 | مخرج |',
                   '| 2 | 1 | م | لاحقاً | مخرج |'):
        assert ws.schedule(SECTIONS, answer, 'ar') == SECTIONS, answer


def test_a_phase_lasts_as_long_as_its_work():
    body = SECTIONS['roadmap'].replace('التأسيس', 'التأسيس (الأشهر 1-2)').replace(
        'البناء', 'البناء (الأشهر 6-12)')
    out = ws.fit_phases({'roadmap': body})['roadmap']
    assert out == body.replace('(الأشهر 1-2)', '(الأشهر 1-3)')
    assert ws.fit_phases({'roadmap': 'نص'})['roadmap'] == 'نص'


def test_the_main_work_of_a_gap_is_an_initiative():
    sections = dict(SECTIONS, gaps='| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
                    '| 1 | غياب الإدارة | و | حرجة | مفتوحة |\n| 2 | غياب خطة الاستمرارية | و | عالية | مفتوحة |\n')
    assert ws.trace_lists(sections)['gaps'] == ['غياب الإدارة', 'غياب خطة الاستمرارية']
    row = '| 2 | 0 | 1 | إعداد خطة الاستمرارية | توثيق البدائل | خطة معتمدة |'
    out = ws.schedule(sections, 'لا يوجد\n\n' + row, 'ar')
    assert out['roadmap'] == sections['roadmap']
    assert out['pillars'] == sections['pillars'] + (
        '| 3 | إعداد خطة الاستمرارية | معالجة الفجوة 2: توثيق البدائل | خطة معتمدة |\n')
    for bad in (row.replace('| 2 | 0', '| 7 | 0'), row.replace('0 | 1', '0 | 4'),
                '| 2 | 1 | - | - | - | - |', '| 2 | 0 | 1 | - | - | - |',
                row.replace('إعداد خطة الاستمرارية', 'إعداد سياسة الجودة')):
        assert ws.schedule(sections, bad, 'ar') == sections


def _roadmap(first, second):
    head = '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |\n|---|---|---|---|---|\n'
    return {'roadmap': f'### المرحلة 1: أ\n\n{head}{first}\n### المرحلة 2: ب\n\n{head}{second}'}


def test_the_same_work_in_two_phases_is_one_row():
    a, z = '| 1 | عمل أول | م | الأشهر 4-9 | و |\n', '| 9 | عمل أخير | م | الأشهر 18-20 | و |\n'
    out = ws.one_row(_roadmap(
        a + '| 2 | إعداد خطة التعافي — الفجوة 6 | م | الأشهر 13-17 (يمتد إلى المرحلة 2) | مسودة |\n',
        '| 1 | استكمال خطة التعافي واختبارها بتمرينين — الفجوة 6 | م | الأشهر 13-17 | خطة مختبرة |\n' + z))
    assert out == _roadmap(a, '| 1 | إعداد خطة التعافي واختبارها بتمرينين — الفجوة 6 | م '
                           '| الأشهر 13-17 | مسودة، خطة مختبرة |\n' + z.replace('9 |', '2 |', 1))
    # work that began beside the rest of the first phase stays there
    out = ws.one_row(_roadmap(
        a + '| 2 | توسيع النظام القائم — الفجوة 5 | م | الأشهر 4-7 | هيكل |\n',
        '| 1 | استكمال توسيع النظام — الفجوة 5 | م | الأشهر 4-7 | نظام |\n' + z))
    assert out == _roadmap(
        a + '| 2 | توسيع النظام القائم — الفجوة 5 | م | الأشهر 4-7 | هيكل، نظام |\n',
        z.replace('9 |', '1 |', 1))
    # a later test of the same gap is other work
    two = _roadmap(a, '| 1 | إعادة اختبار الخطة — الفجوة 1 | م | الأشهر 18-19 | و |\n')
    assert ws.one_row(two) == two


def _dated():
    out = _roadmap(
        '| 1 | إنشاء الإدارة | م | الأشهر 1-3 | و |\n| 2 | تأهيل الفريق | م | الأشهر 5-6 | و |\n',
        '| 1 | تحليل الأثر | م | الأشهر 4-6 (يبدأ في المرحلة 1) | تقرير |\n'
        '| 2 | خطة الاستمرارية | م | الأشهر 7-11 | خطة |\n')
    out['roadmap'] = out['roadmap'].replace(': أ', ': أ (الأشهر 1-6)').replace(
        ': ب', ': ب (الأشهر 6-12)')
    return out


def test_work_is_listed_in_the_phase_it_begins_in():
    first, second = ws.in_its_phase(_dated())['roadmap'].split('### المرحلة 2')
    assert ('| 2 | تحليل الأثر | م | الأشهر 4-6 | تقرير |\n'
            '| 3 | تأهيل الفريق |') in first
    assert 'تحليل الأثر' not in second and '| 1 | خطة الاستمرارية |' in second
    # headings without months say nothing about where work belongs
    bare = {'roadmap': _dated()['roadmap'].replace(' (الأشهر 1-6)', '')}
    assert ws.in_its_phase(bare) == bare


def test_an_initiative_has_the_months_of_its_row():
    row = '| 1 | تأهيل الفريق | برنامج يُنفَّذ في الأشهر 1-3 بالتوازي مع الإنشاء، بمدرب | سجل |'
    sections = dict(_dated(), pillars=row)
    assert 'تأهيل الفريق (الأشهر 1-3)' in ws.schedule_prompt(
        dict(sections, pillars=SECTIONS['pillars'].replace(
            '| 2 | إعداد سياسة الجودة | و | م |', row)), 'ar')
    assert ws.same_months(sections)['pillars'] == (
        '| 1 | تأهيل الفريق | برنامج يُنفَّذ في الأشهر 5-6، بمدرب | سجل |')
    late = row.replace('الأشهر 1-3 بالتوازي مع الإنشاء', 'المصنع ابتداءً من الشهر 9')
    assert 'المصنع خلال الأشهر 5-6، بمدرب' in ws.same_months(dict(sections, pillars=late))['pillars']
    same = dict(sections, pillars=row.replace('1-3', '5-6'))
    assert ws.same_months(same) == same


HEAD = '| # | المبادرة | الوصف | المخرج المتوقع |\n|---|---|---|---|\n'


def _pillars():
    return {'gaps': '| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
                    '| 1 | غياب التقارير | و | عالية | مفتوحة |\n| 2 | غموض الأدوار | و | عالية | مفتوحة |\n',
            'pillars': f'### الركيزة 1: أ\n\n{HEAD}'
                       '| 1 | لوحة متابعة مركزية — معالجة الفجوة 1 | في الأشهر 8-12 | لوحة |\n'
                       '| 2 | توثيق أدوار الفروع — معالجة الفجوة 2 | و | مصفوفة |\n\n'
                       f'### الركيزة 2: ب\n\n{HEAD}'
                       '| 1 | تقرير دوري — معالجة الفجوة 1 | و | تقرير |\n'
                       '| 2 | مصفوفة أدوار الفروع — معالجة الفجوة 2 | و | مصفوفة |\n'
                       '| 3 | تقييم سنوي — معالجة الفجوة 1 | و | تقرير |\n'}


def test_an_initiative_is_not_added_again_without_its_ending():
    row = '| 1 | 0 | 1 | لوحة متابعة مركزية | عرض المستوى | لوحة تشغيلية |'
    assert ws.schedule(_pillars(), row, 'ar')['pillars'] == _pillars()['pillars']
    # and its months follow a roadmap row that says «يعالج الفجوة 1 (…)»
    road = _roadmap('', '| 1 | لوحة متابعة مركزية — يعالج الفجوة 1 (غياب التقارير)، وفق المعيار '
                    '| م | الأشهر 9-13 | لوحة |\n')
    assert 'في الأشهر 9-13' in ws.same_months(dict(_pillars(), **road))['pillars']


def test_work_repeated_in_another_pillar_is_said_once():
    before = _pillars()['pillars']
    out = ws.schedule(_pillars(), '| 2 | 4 |', 'ar')['pillars']
    assert out == before.replace(
        '| 2 | مصفوفة أدوار الفروع — معالجة الفجوة 2 | و | مصفوفة |\n| 3 |', '| 2 |')
    for other in ('| 1 | 4 |',      # another gap: other work
                  '| 4 | 2 |',      # the pillar would keep one row
                  '| 4 | 4 |', '| 2 | 9 |'):
        assert ws.schedule(_pillars(), other, 'ar')['pillars'] == before, other


def test_a_test_after_the_appointment_waits_for_it():
    a = '| 1 | منهجية — يعالج الفجوة 4 | م | الأشهر 4-8 | و |\n'
    b = '| 2 | تعيين الملاك — يعالج الفجوة 6 | م | الأشهر 9-13 | و |\n'
    late = '| 1 | خطط المعالجة — يعالج الفجوة 7 | م | الأشهر 13-18 | و |\n| 2 | قياس الأثر | م | الشهر 24 | و |\n'
    test = '| 3 | إعادة اختبار الدورة بعد تعيين الملاك رسمياً (الفجوة 6) | م | الشهر 12 | مقارنة بالشهر 7 |\n'
    assert ws.after_it_ends(_roadmap(a + b + test, late)) == _roadmap(a + b, (
        late.split('\n')[0] + '\n' + test.replace('| 3 |', '| 2 |').replace('الشهر 12', 'الشهر 14')
        + '| 3 | قياس الأثر | م | الشهر 24 | و |\n'))
    fine = _roadmap(a + b, late + test.replace('الشهر 12', 'الشهر 15'))
    assert ws.after_it_ends(fine) == fine


def test_lines_of_the_template_stay_out_of_the_document():
    told = '⚠ هذه الركيزة يجب أن تحتوي فقرة سرد خاصة بها + جدول خاص بها. لا تدمج مع الركائز الأخرى.'
    out = ws.cleaned({'pillars': f'## 2. الركائز\n\n### الركيزة 2: ب\n\n{told}\n\nنص الركيزة.\n'})
    assert out['pillars'] == '## 2. الركائز\n\n### الركيزة 2: ب\n\nنص الركيزة.'
    kept = '⚠ تحفظ الضمان: لا تكشف الأدلة السبب.'
    assert kept in ws.cleaned({'gaps': f'## 4. الفجوات\n\n{kept}'})['gaps']
    source = open('app.py', encoding='utf-8').read()
    assert '⚠ هذه الركيزة يجب' not in source and '⚠ قاعدة العدد' not in source


def test_bold_words_in_a_cell_are_shown_bold():
    text = open('static/js/rel32-preview-table-schema.js', encoding='utf-8').read()
    assert "'<td>'+esc(val)+'</td>'" not in text and '<strong>$1</strong>' in text


def test_the_main_work_keeps_the_agreed_months():
    from release_engine_v3 import gap_diagnosis as gd
    gaps = [{'name': f'فجوة رقم {n}', 'action': 'عمل', 'months': m, 'measure': 'نسبة: 90%'}
            for n, m in ((1, '1-3'), (2, '4-7'))]
    for lang, word in (('ar', 'معالجة الفجوة'), ('en', 'closes gap')):
        prompt = 'نص\n' + gd.schedule_rule(gaps, lang) + '\nنص'
        row = f'| 1 | تعيين الملاك — {word} 2: انقطاع | م | الأشهر 4-6 (يبدأ الشهر 4) | و |\n'
        test = '| 2 | قياس أول للفجوة 2 | م | الشهر 12 | و |\n'
        out = ws.on_time(_roadmap(row, test), prompt)
        assert out == _roadmap(row.replace('4-6 (يبدأ الشهر 4)', '4-7'), test)
        assert ws.on_time(out, prompt) == out
        assert ws.on_time(_roadmap(row, test), 'نص') == _roadmap(row, test)


def test_an_initiative_waits_for_the_work_it_needs():
    a = '| 1 | شهية المخاطر | م | الأشهر 1-3 | و |\n| 2 | تعيين الملاك | م | الأشهر 4-7 | و |\n'
    b = '| 1 | منهجية | م | الأشهر 8-12 | و |\n'
    sections = dict(_roadmap(a, b), pillars=f'### الركيزة 1: أ\n\n{HEAD}'
                    '| 1 | توعية الملاك | جلسات خلال الأشهر 3-5 | سجل |\n')
    out = ws.schedule(sections, '| 1 | 1 | مدير المخاطر | 3-5 | سجلات الحضور | 1.2 |', 'ar')
    assert out['roadmap'] == _roadmap(a, b + '| 2 | توعية الملاك | مدير المخاطر | الأشهر 8-10 '
                                      '| سجلات الحضور |\n')['roadmap']
    assert 'خلال الأشهر 8-10' in ws.same_months(out)['pillars']
    # nothing to wait for, or it comes after that work already
    for months, waits in (('3-5', '0'), ('3-5', '9.9'), ('8-9', '1.2')):
        out = ws.schedule(sections, f'| 1 | 1 | مدير المخاطر | {months} | سجلات الحضور | {waits} |', 'ar')
        assert f'| الأشهر {months} | سجلات' in out['roadmap']


def test_added_work_is_listed_in_the_phase_running_by_then():
    a, b = '| 1 | سياسة | م | الأشهر 1-3 | و |\n', '| 1 | مراقبة | م | الأشهر 4-9 | و |\n'
    sections = dict(_roadmap(a, b), pillars=f'### الركيزة 1: أ\n\n{HEAD}'
                    '| 1 | تعيين مسؤول المخاطر | و | قرار |\n')
    row = '| 1 | 2 | اللجنة | 1-3 | قرار تعيين | 0 |'
    added = '| 2 | تعيين مسؤول المخاطر | اللجنة | الأشهر 1-3 | قرار تعيين |\n'
    assert ws.schedule(sections, row, 'ar')['roadmap'] == _roadmap(a + added, b)['roadmap']


def test_work_begun_and_completed_is_one_row():
    other = '| 1 | عمل | م | الأشهر 4-9 | و |\n'
    begun = ('| 2 | بدء بناء النظام — معالجة الفجوة 6: وضع هيكله، تمهيداً لاكتماله في المرحلة الثانية '
             '| م | الأشهر 5-12 (يمتد) | هيكل |\n')
    rest = '| 1 | استكمال النظام — معالجة الفجوة 6 | م | الأشهر 5-14 | نظام |\n'
    last = '| 2 | وثيقة | م | الأشهر 15-18 | و |\n'
    out = ws.one_work(_roadmap(other + begun, rest + last))
    assert out == _roadmap(
        other + '| 2 | بناء النظام — معالجة الفجوة 6: وضع هيكله | م | الأشهر 5-14 | هيكل، نظام |\n',
        last.replace('| 2 |', '| 1 |'))
    # completed long after, or for another gap: other work
    for second in (rest.replace('5-14', '20-22'), rest.replace('الفجوة 6', 'الفجوة 7')):
        two = _roadmap(other + begun, second + last)
        assert ws.one_work(two) == two


def test_a_word_in_a_third_language_is_replaced():
    from release_engine_v3 import one_language as ol
    text = '| 1 | دور رسمي (штатный أو مُكلَّف) | أداة SHAP و σ |'
    assert ol.words(text) == ['штатный'] and not ol.words(text, 'штатный')
    assert 'штатный' in ol.prompt(text, ['штатный'], 'ar')
    assert ol.replaced(text, ['штатный'], '| ١ | دائم |') == text.replace('штатный', 'دائم')
    for useless in ('', '| 1 | штат |', 'لا أعرف'):
        assert ol.replaced(text, ['штатный'], useless) == text.replace('штатный أو ', '')


def test_every_document_is_written_in_one_language(monkeypatch):
    import app as A
    asked = []

    def answer(prompt, lang, **_kw):
        asked.append(prompt)
        return '| 1 | دائم |' if len(asked) > 1 else 'دور штатный في الشركة.'
    monkeypatch.setattr(A, 'generate_ai_content', answer)
    assert A._generate_document('اكتب', 'ar', 'policy') == ('دور دائم في الشركة.', True)
    assert len(asked) == 2
