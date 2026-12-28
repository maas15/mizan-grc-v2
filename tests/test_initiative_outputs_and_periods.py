"""An own initiative names the output that closes its gap, and the saved
objectives show the whole period the exported files show."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from release_engine_v3 import display_parity as dp  # noqa: E402
from release_engine_v3 import org_sections as org  # noqa: E402
from release_engine_v3.generated_gaps import closing_output  # noqa: E402

# the guides of a hospital's strategy, as generated
GUIDES = [
    ('غياب حوكمة الأمن السيبراني / CISO',
     ['قرار تعيين رسمي مع توصيف وظيفي واضح',
      'سياسة أمن سيبراني مُعتمدة ومُبلَّغ بها جميع الموظفين',
      'إطار حوكمة موثق مع أول تقرير مخاطر مُقدَّم للإدارة',
      'برنامج توعية مُنفَّذ مع قياس معدلات الاجتياز'], 'إطار حوكمة'),
    ('غياب خطة العمل اليدوي عند توقف نظام الملف الصحي الإلكتروني',
     ['قائمة عمليات حيوية مُصنَّفة بأولويات استمرارية الأعمال',
      'دليل إجراءات العمل اليدوي مُعتمد ومُوزَّع على الأقسام',
      'نتائج اختبار الاستعادة موثقة مع تحديد الفجوات التشغيلية',
      'تقرير تدريب وتقييم جاهزية الفرق السريرية'], 'دليل إجراءات العمل'),
    ('إرسال بيانات المرضى إلى مختبرات خارجية دون ضوابط',
     ['خريطة تدفق بيانات المرضى إلى الجهات الخارجية',
      'اتفاقيات أمنية موقعة مع كل مختبر خارجي',
      'قنوات نقل مشفرة موثقة مع اختبار تحقق فني',
      'قواعد رصد مُفعَّلة مع سجل تنبيهات مراجعة شهرية'], 'اتفاقيات أمنية'),
    ('أجهزة طبية متصلة بأنظمة تشغيل منتهية الدعم',
     ['سجل أصول الأجهزة الطبية مُصنَّفاً حسب مستوى المخاطرة',
      'شبكات VLAN مُفعَّلة وموثقة مع سياسات تحكم في الوصول',
      'قواعد كشف مُفعَّلة ومختبرة على بيئة الأجهزة الطبية',
      'خطة ترقية موثقة لكل جهاز بمواعيد تنفيذ مُلزِمة'], 'خطة ترقية'),
    ('عدم فصل شبكة الزوار عن الشبكة السريرية',
     ['مخطط شبكي موثق يُظهر مناطق التداخل الحالية',
      'بنية VLAN مُطبَّقة ومختبرة مع توثيق قواعد جدار الحماية',
      'حساسيات IDS مُفعَّلة مع تكاملها في لوحة مراقبة SOC',
      'تقرير اختبار الاختراق مع إغلاق جميع الثغرات المكتشفة'],
     'تقرير اختبار الاختراق'),
    ('غياب مركز العمليات الأمنية SOC وقدرات SIEM',
     ['قرار نموذج SOC مُدعَّم بتحليل التكلفة والمنفعة',
      'منصة SIEM مُنشأة ومتلقية للسجلات من المصادر الحيوية',
      'مكتبة قواعد كشف موثقة ومختبرة في بيئة المستشفى',
      'تكامل EDR/XDR-SIEM مُفعَّل وموثق مع اختبار تحقق'], 'SIEM'),
    ('ضعف قدرات الاستجابة للحوادث / CSIRT',
     ['ميثاق CSIRT مُعتمد مع هيكل تنظيمي واضح',
      'خطة استجابة موثقة ومُصادَق عليها من القيادة',
      'مصفوفة تصنيف حوادث مُعتمدة مع بروتوكول إشعار واضح',
      'تقرير التمرين مع قائمة الدروس المستفادة وخطة المعالجة'],
     'خطة استجابة'),
]


@pytest.mark.parametrize('name,outputs,expected', GUIDES)
def test_output_belongs_to_the_gap(name, outputs, expected):
    got = closing_output(name, outputs)
    assert got in outputs[1:]
    assert expected in got


def test_edges():
    assert closing_output('غياب شيء', []) == ''
    assert closing_output('غياب شيء', ['', '']) == ''
    assert closing_output('غياب شيء', ['الأول']) == 'الأول'
    assert closing_output('غياب شيء', ['الأول', 'الثاني', 'الثالث']) == 'الثالث'


def test_own_initiative_uses_it():
    name, outputs, expected = GUIDES[0]
    gap = org.OrgGap(name, 'لا يوجد إطار حوكمة', 'عالية', 'ecc_governance',
                     'governance_ciso',
                     tuple(('تعيين مسؤول أمن المعلومات', 'CISO', o)
                           for o in outputs))
    assert expected in gap.output


TABLE = """## الرؤية

| # | الهدف الاستراتيجي | المستهدف القابل للقياس | المبرر | الإطار الزمني |
|---|---|---|---|---|
| 1 | ترسيخ حوكمة الأمن السيبراني ودور CISO | اعتماد هيكل | قيادة | 6 أشهر |
| 2 | تحقيق الامتثال لضوابط NCA ECC | 90% | مواءمة | 18 شهر |
| 3 | خفض الثغرات وسطح الهجوم | 95% | تقليل | 12 شهراً |
| 4 | بناء قدرات الاستجابة للحوادث عبر CSIRT | تشغيل | احتواء | 9 أشهر |

| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |
|---|---|---|---|---|
| 1 | تحقيق الامتثال لضوابط NCA ECC | CISO | أ | 18 شهر |"""


def test_periods_match_the_files():
    out = dp.objective_periods_as_exported(TABLE)
    assert '| قيادة | 1-6 أشهر |' in out
    assert '| مواءمة | 12-18 شهراً |' in out
    assert '| تقليل | 12 شهراً |' in out          # a single figure stays
    assert '| احتواء | 9 أشهر |' in out            # not the catalogue period
    assert out.endswith('| أ | 18 شهر |')          # another table
    assert dp.objective_periods_as_exported(out) == out
    assert '12-18 شهراً' in dp.display_as_exported(
        TABLE, lang='ar', domain='Cyber Security', selected=['NCA ECC'])
