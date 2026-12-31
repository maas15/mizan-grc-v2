# -*- coding: utf-8 -*-
"""The board summary is written in the page's language, checked and saved."""
import json
import os
import re

import pytest

from release_engine_v3 import board_summary as bs


def _table(header, rows):
    cells = [c.strip() for c in header.strip('|').split('|')]
    out = [header, '|' + '---|' * len(cells)]
    for n in range(1, rows + 1):
        out.append('| ' + ' | '.join(
            str(n) if c == '#' else f'{c} {n}' for c in cells) + ' |')
    return '\n'.join(out)


def paper(lang):
    """An answer that follows the prompt: its own headings and tables."""
    text = bs.prompt(lang, domain='X', profile='', gaps='', frameworks=['PDPL'])
    text = text[text.index('## 1. '):]
    fill = ('فقرة عن المنظمة وقرارها القادم. ' if lang == 'ar'
            else 'A paragraph on the organisation and its next decision. ') * 5
    out = []
    for line in text.split('\n'):
        if re.fullmatch(r'\|[-|]+\|', line):
            continue
        if line.startswith('| '):
            block = _table(line, 6)
            out += [block] * (3 if '## 2. ' in '\n'.join(out)
                              and '## 3. ' not in '\n'.join(out) else 1)
        elif line.startswith('('):
            out.append(fill)
        else:
            out.append(re.sub(r'\(.*\)$', fill, line) if '**' in line else line)
    return '\n\n'.join(out)


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_prompt_names_only_the_selected_frameworks(lang):
    text = bs.prompt(lang, domain='X', profile='P', gaps='G', frameworks=['PDPL'])
    assert 'PDPL' in text
    assert not re.search(r'NCA|SAMA|SDAIA|NDMO|DGA|ISO|COSO|CISO|2030', text)


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_a_complete_paper_is_usable(lang):
    sections = bs.split(paper(lang))
    assert tuple(sections) == bs.KEYS
    assert bs.problems(sections, lang) == {}


def test_a_thin_or_foreign_section_is_named():
    sections = bs.split(paper('ar'))
    sections['kpis'] = bs.split(paper('en'))['kpis']
    del sections['roadmap']
    bad = bs.problems(sections, 'ar')
    assert set(bad) == {'kpis', 'roadmap'}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    os.environ.setdefault('SECRET_KEY', 'test-secret')
    import app as module
    monkeypatch.setattr(module, 'check_generation_rate_limit',
                        lambda *a, **k: (True, 0))
    monkeypatch.setattr(module, 'check_usage_limit',
                        lambda *a, **k: (True, 0, 10))
    with module.app.app_context():
        conn = module.get_db()
        conn.execute("INSERT OR IGNORE INTO users(username,email,password_hash)"
                     " VALUES('board','board@x','x')")
        conn.commit()
        uid = conn.execute(
            "SELECT id FROM users WHERE username='board'").fetchone()[0]
    c = module.app.test_client()
    with c.session_transaction() as s:
        s.update(user_id=uid, username='board', role='user', csrf_token='T')
    return module, c


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_it_is_saved_in_the_language_of_the_page(client, monkeypatch, lang):
    module, c = client
    asked = []

    def answer(prompt, language='en', **_k):
        module._AI_ANSWER.cut = False
        if bs.HEADINGS[lang][0] not in prompt:
            return '{}'
        asked.append(prompt)
        text = paper(lang)
        # the first answer lacks its last section; it is asked for again
        return text.split('## 6. ')[0] if len(asked) == 1 else text

    monkeypatch.setattr(module, 'generate_ai_content', answer)
    reply = c.post('/api/generate-strategy', headers={'X-CSRFToken': 'T'}, json={
        'domain': 'Data Management', 'language': lang, 'doc_subtype': 'board',
        'org_name': 'Oasis', 'sector': 'Government', 'maturity_level': 'initial',
        'frameworks': ['PDPL (Personal Data Protection Law)'],
        'generation_mode': 'drafting', 'challenges': 'c'}).get_json()
    assert reply['success'], reply
    # the paper, its missing section, which activity completes each objective,
    # the reading that makes them agree, and the last one for what still
    # contradicts itself
    assert len(asked) == 5
    assert reply['strategy_id']
    titles = [s['title'] for s in reply['content_json']['sections']]
    assert titles == [f'{n}. {h}' for n, h in enumerate(bs.HEADINGS[lang], 1)]
    with module.app.app_context():
        row = module.get_db().execute(
            'SELECT * FROM strategies WHERE id=?',
            (reply['strategy_id'],)).fetchone()
        assert row['language'] == lang
        assert row['document_title'].startswith(
            'ملخص مجلس الإدارة' if lang == 'ar' else 'Board Executive Summary')
        assert json.loads(row['sections_json'])['_contract_meta']['board']
        assert module._written_strategy_sections(row)


def test_the_objectives_and_the_dashboard_follow_the_roadmap():
    for lang in ('ar', 'en'):
        sections = bs.split(paper(lang))
        ask = bs.align_prompt(sections, lang)
        assert all(sections[k] in ask for k in (
            'vision', 'roadmap', 'kpis', 'confidence'))
        assert sections['pillars'] not in ask
        new = {k: v.replace('1 |', '1 x |') for k, v in sections.items()}
        answer = '\n\n'.join((new['vision'], new['kpis']))
        out = bs.aligned(sections, answer, lang)
        assert out['vision'] == new['vision'] and out['kpis'] == new['kpis']
        assert out['roadmap'] == sections['roadmap']
        # an unusable answer changes nothing
        assert bs.aligned(sections, 'no', lang) == sections


def test_every_raci_row_has_somebody_who_does_the_work():
    body = ('| مسار | مجلس | إدارة | قائد |\n|---|---|---|---|\n'
            '| الكتالوج | I | C | A |\n| الميثاق | A | R | C |')
    assert bs.with_a_doer(body) == body.replace('| I | C | A |', '| I | C | A/R |')


def test_the_corrections_are_not_listed_for_the_board():
    sections = bs.split(paper('ar'))
    notes = ('\n\n---\n\n**ملاحظات التعديل الجوهرية:**\n\n'
             '- المؤشر 1: صُحِّح إلى أقل من 5%.')
    out = bs.aligned(sections, sections['vision'] + notes + '\n\n'
                     + sections['kpis'] + notes, 'ar')
    assert out == sections


def test_a_period_of_weeks_keeps_the_words_of_the_user():
    told = 'والتقارير المرفوعة للمجلس تتأخر أسبوعين'
    body = {'kpis': '| الدورة | 14 يوم عمل (أسبوعان) | 3 أيام عمل |\n| ب | 14 يوم عمل |'}
    assert bs.as_told(body, told) == {
        'kpis': '| الدورة | أسبوعان | 3 أيام عمل |\n| ب | أسبوعان |'}
    assert bs.as_told(body, 'تتأخر 14 يوم عمل') == body
    assert bs.as_told(body, None) == body


def test_every_raci_row_has_somebody_accountable():
    body = '| مسار | مجلس | إدارة | قائد |\n|---|---|---|---|\n| التعارض | I | C | R |'
    assert bs.with_a_doer(body) == body.replace('| R |', '| A/R |')


def test_the_recommendation_follows_the_roadmap_too():
    sections = bs.split(paper('ar'))
    table, advice = bs._parted(sections['confidence'])
    assert '**التوصية:**' in advice
    new = f'{table}\n\n**التوصية:** يُعتمد البدء، ويكتمل اختبار التعافي في الشهر السادس.' + ' نص.' * 20
    notes = '\n\n**ملاحظات التعديل:** صُحِّحت المهلة.'
    assert bs.aligned(sections, new + notes, 'ar')['confidence'] == new
    # without a recommendation the first one stays
    assert bs.aligned(sections, table + notes, 'ar') == sections


def test_how_the_table_was_filled_is_not_told_to_the_board():
    sections = bs.split(paper('ar'))
    head, rest = sections['kpis'].split('\n\n', 1)
    title, rest = rest.split('\n\n', 1)
    told = 'الإطار الزمني في عمود «المستهدف بعد 12 شهراً» يعكس المرحلة المتوقعة لكل مؤشر.'
    out = bs.aligned(sections, '\n\n'.join((head, title, told, rest)), 'ar')
    assert told not in out['kpis'] and '| المؤشر' in out['kpis']
