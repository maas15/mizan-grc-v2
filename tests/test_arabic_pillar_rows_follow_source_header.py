"""Arabic pillar cells are placed by the source header, not by position.

The Arabic schema starts with "#". A source table without that column was
filled positionally: the initiative name was lost, the description showed
under "المبادرة", the owner under "المخرج المتوقع", and "المسؤول" was "—".
"""
import professional_strategy_render as psr

_NO_NUMBER = """### حوكمة الذكاء الاصطناعي والأخلاقيات

نص تمهيدي للركيزة.

| المبادرة | الوصف | المخرج المتوقع | المسؤول |
|---|---|---|---|
| إطار حوكمة الذكاء الاصطناعي | اعتماد سياسة الحوكمة والأدوار | سياسة حوكمة معتمدة | رئيس حوكمة الذكاء الاصطناعي |
| مبادئ الأخلاقيات | اعتماد مبادئ الأخلاقيات | ميثاق أخلاقيات معتمد | مسؤول أخلاقيات الذكاء الاصطناعي |
"""


def _rows(text):
    return psr._parse_pillar_block_chunks(text, 'ar')[0]['table']['rows']


def test_table_without_number_column_is_aligned():
    rows = _rows(_NO_NUMBER)
    assert rows[0] == [
        '1', 'إطار حوكمة الذكاء الاصطناعي', 'اعتماد سياسة الحوكمة والأدوار',
        'سياسة حوكمة معتمدة', 'رئيس حوكمة الذكاء الاصطناعي']
    assert rows[1][0] == '2'
    assert rows[1][4] == 'مسؤول أخلاقيات الذكاء الاصطناعي'


def test_table_with_number_column_is_unchanged():
    text = (_NO_NUMBER
            .replace('| المبادرة |', '| # | المبادرة |')
            .replace('|---|---|---|---|', '|---|---|---|---|---|')
            .replace('| إطار حوكمة', '| 1 | إطار حوكمة')
            .replace('| مبادئ الأخلاقيات |', '| 2 | مبادئ الأخلاقيات |'))
    assert _rows(text) == _rows(_NO_NUMBER)


def test_owner_header_variant_and_missing_description():
    text = """### ركيزة

| المبادرة | المخرج | المالك |
|---|---|---|
| جرد النماذج | سجل نماذج معتمد | مدير مخاطر النماذج |
"""
    assert _rows(text)[0] == [
        '1', 'جرد النماذج', '—', 'سجل نماذج معتمد', 'مدير مخاطر النماذج']


def test_english_tables_are_not_touched():
    text = """### Governance

| Initiative | Description | Expected Deliverable | Owner |
|---|---|---|---|
| AI policy | Approve the policy | Approved policy | Head of AI Governance |
"""
    tbl = psr._parse_pillar_block_chunks(text, 'en')[0]['table']
    assert tbl['rows'][0] == [
        'AI policy', 'Approve the policy', 'Approved policy',
        'Head of AI Governance']
