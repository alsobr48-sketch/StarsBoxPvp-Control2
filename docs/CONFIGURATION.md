# StarsBoxPvp — إدارة إعدادات السيرفر (محليًا، Dry Run إلزامي)

## النطاق

`src/starsboxpvp/config_manager.py` يعمل على **نسخ محلية يزوّدها المشغّل** من ملفات
YAML وJSON وProperties. لا يتصل بسيرفر ولا يعدّل أي إعداد إنتاجي.
الوضع الإلزامي لأي تغيير مقترح هو **Dry Run**: مقارنة وتحقق وتهيئة محلية فقط،
على أن يبقى ملف «الأصل» المحلي دون مساس حتى خطوة تراجع صريحة واعية.

## الأوامر الجاهزة

```bash
# 1) صحة الصياغة (+ تحقق مخطط اختياري)
PYTHONPATH=src python3 -m starsboxpvp.config_manager validate path/to/config.yml
PYTHONPATH=src python3 -m starsboxpvp.config_manager validate path/to/server.properties --schema config/schema.server-properties.example.json

# 2) مقارنة قديم/جديد في Dry Run (قيم الأسرار مُقنّعة دائمًا)
PYTHONPATH=src python3 -m starsboxpvp.config_manager diff old.yml new.yml

# 3) تهيئة مقترح محليًا مع نسخة احتياطية ومانيفست هاش
PYTHONPATH=src python3 -m starsboxpvp.config_manager stage old.yml new.yml \
  --stage-dir staging --permission STAGE

# 4) تراجع محلي مؤكد بعد التحقق من الهاشات
PYTHONPATH=src python3 -m starsboxpvp.config_manager rollback \
  --stage-dir staging --target old.yml --permission STAGE --confirm
```

## ماذا تتحقق منه الأداة؟

- **الصياغة:** YAML آمن (`safe_load` فقط)، JSON قياسي، Properties بسطور `key=value`.
- **المفاتيح المفقودة والأنواع والنطاقات:** عبر مخطط JSON يزوّده المشغّل
  (`keys` فيها `type` من `bool/int/number/string/list/object`، و`min/max`،
  و`choices`، و`pattern`، و`required`) مع خيار `allow_unknown`.
  تنبيه دقيق: القيمة المنطقية (`true`) ليست عددًا صحيحًا رغم تشابههما في Python.
- **المختلفات:** إضافة/حذف/تعديل لكل مفتاح مسطّح (نقاط للتداخل، فهارس للقوائم)،
  مع إخفاء قيم أي مفتاح يبدو حاملًا لسر (`password/token/secret/...`).
- **المفاتيح الحساسة:** المفاتيح `online-mode` و`enable-rcon` و`rcon.password`
  موسومة دائمًا. تغييرها يظهر كتحذير صريح «يتطلب مراجعة يدوية ولا يمكن تطبيقه على أي خادم
  في هذا البناء»، ولا تمر أبدًا بصمت.
- **أخطاء المخطط تمنع التهيئة:** طلب `stage` مع أخطاء تحقق (قيم خاطئة/مفاتيح مطلوبة مفقودة)
  يُرفض قبل كتابة أي ملف تهيئة.

## التهيئة والتراجع (STAGE)

عند `stage` تُنشأ داخل مجلد التهيئة المحلي فقط:

```text
<stage-dir>/
├── backups/<timestamp>_<file>.bak     ← نسخة الملف الأصلي المحلي
├── staged/<file>                      ← المحتوى المقترح الجديد
└── stage-manifest.json                ← هاشات وأسماء الملفات والمفاتيح الحساسة المتغيرة
```

- الأصل المحلي (`old`) لا يُعدَّل إطلاقًا في خطوة التهيئة؛ تُتحقق نسخة الـ staged
  بأنها تُحلَّل بنجاح وبصمتها مطابقة لملف المقترح.
- التراجع يتطلب `--confirm` وصلاحية STAGE، ويتحقق أن اسمي الملفين في المانيفست
  اسمان أساسيان نظيفان (لا مسارات مخترقة)، وأن هاش النسخة الاحتياطية والـ staged
  يطابقان المانيفست قبل نسخ النسخة الاحتياطية فوق الهدف المحلي، ثم إعادة تحقق الهاش بعد النسخ.
- أي تلاعب بالمانيفست (مسار `../` مثلًا) يُكتشف ويُرفض دون أي كتابة.

## مخطط مثال

`config/schema.server-properties.example.json` قالب توثيقي لأنواع ونطاقات مفاتيح معروفة،
وليس نسخة من إعدادات حقيقية. ليست وظيفته ضبط أي قيمة إنتاج؛ انظر [config/README.md](../config/README.md).

## اختبارات

تحليل سليم/فاسد للصيغ الثلاث، إخفاء قيم الأسرار من المقارنات والخطط،
كشف فقدان مفتاح مطلوب ونوع خاطئ ونطاق واختيار ومفتاح مجهول،
وضع Dry Run مع بقاء الأصل كما هو بهاشه، تهيئة محلية كاملة ثم تراجع يعيد المحتوى والهاش الأصليين،
ورفض التهيئة عند أخطاء التحقق، ورفض مانيفست مهيضة المسارات.
