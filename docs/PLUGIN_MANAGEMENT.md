# StarsBoxPvp — إدارة الإضافات (جرد محلي فقط)

## الحالة

`src/starsboxpvp/plugin_manager.py` يجرد ملفات jars محلية يزوّدها المشغّل:
لا ينزّل أي إضافة، لا يحدث أي jar حقيقي، ولا يحذف أي ملف.
القائمة الأولية المعروفة للمشروع (دون أي افتراض أن الإصدارات الحالية لم تتغير):

AuthMe, FloodPass, Geyser-Spigot, GrimAC, LuckPerms, StarsBoxPvp, StarsGuardAI,
ViaBackwards, ViaRewind, ViaVersion, WorldEdit, WorldGuard, floodgate, packetevents

هذه أسماء أولية للجرد فقط — الآلة لا تفترض وجود ولا إصدار أي منها، وكل مقارنة
تتم فقط مقابل ملف توقعات موثّق يزوّده المشغّل من جرد فعلي.

## تشغيل الجرد

```bash
PYTHONPATH=src python3 -m starsboxpvp.plugin_manager \
  --plugins-dir /path/to/plugins \
  --expected your-expected.json \
  --expected-hashes your-hashes.json \
  --paper-version 1.21.11 --java-version 21 \
  --fail-on-error --out inventory.json
```

## ما يُجمع لكل jar

- اسم الملف وحالته (نشط أو `.jar.disabled`) وحجمه.
- اسم الإضافة وإصدارها من `plugin.yml`/`paper-plugin.yml` عند وجودهما،
  وإلا من نمط اسم الملف (`Name-1.2.3.jar`) كاحتياط موثّق.
- `api-version` المعلن، والاعتماديات الصلبة `depend` واللينة `softdepend` وأي `provides`.
- بصمة SHA-256 للملف.
- أعلى نسخة Java مطلوبة مستنتجة من فحص ترويسات ملفات `.class` داخل الـ jar
  (مثال: major 65 ← Java 21).

## ما يُكتشف

| المشكلة | الرمز | الخطورة |
|---|---|---|
| ملف ليس jar/zip صالحًا | `invalid_jar` | ERROR |
| جارات نشطة متعددة بنفس اسم الإضافة أو نفس `provides` | `duplicate_plugin` / `duplicate_provides` | ERROR |
| اعتماد صلب مفقود | `missing_dependency` | ERROR |
| دورة اعتماديات بين إضافات | `dependency_cycle` | ERROR |
| Java المطلوب أحدث من المستهدف (21) | `java_too_new` | ERROR |
| `api-version` أحدث من Paper المستهدف | `api_newer_than_paper` | ERROR |
| `api-version` أقدم من Paper | `api_older_than_paper` | WARN (تحقق من الدعم) |
| إضافة متوقعة غائبة | `expected_plugin_missing` | ERROR |
| إصدار مختلف عن الموثّق | `version_mismatch` | WARN |
| هاش مختلف عن المتوقع | `hash_mismatch` / `hash_target_missing` | ERROR |

ملفات `.jar.disabled` تُجرد وتُعلم كمعطلة ولا تدخل في التكرارات/الاعتماديات النشطة.

## ملف التوقعات

القالب `config/plugins.expected.example.json` فيه الأسماء الأولية بإصدارات `null` عمدًا،
مع `required` قابل للضبط. املأ الإصدارات **فقط** من مخرجات جرد فعلي (`version` و`sha256`
لكل ملف)، ثم احفظ نسختك الموثقة واعتمدها. لا تخمن أي إصدار من الاسم أو الذاكرة.

## حماية الاستبدال (مستقبلًا فقط)

`plan_plugin_replace(...)` يعيد خطة Dry Run فقط: تمنع أي تطبيق ما لم تتوفر نسخة احتياطية
متحقق منها ومعرّف موافقة، وتظل «غير جاهزة» لأن كتابة الخادم غير منفذة في هذا البناء (APPLY مقفل).
أي استبدال مستقبلي لملف jar يجب أن يمر حتمًا بـ: نسخ احتياطي متحقق، تحقق SHA-256 للمصدر الرسمي فقط،
موافقة يدوية صريحة، ثم إعادة تشغيل مجدولة وفحص سجل — ولا تنزيل من مصادر مجهولة أبدًا.
انظر [BACKUP.md](BACKUP.md) و[OPERATIONS.md](OPERATIONS.md).

## ملاحظات أمان الجرد

- تُقرأ jars دون استخراج محتواها إلى القرص (لا Zip-Slip).
- يُقيَّد حجم `plugin.yml` المقروءة بميغابايت واحد كحماية من jars مضغوطة خبيثة الحجم.
- كل النتائج محلية؛ ولا تُرفع jars أو هاشاتها إلى أي خادم في هذا البناء.
