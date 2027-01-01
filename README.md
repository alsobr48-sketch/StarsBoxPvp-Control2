# StarsBoxPvp-Control2

# StarsBoxPvp

نظام تحكم ومراقبة آمن لسيرفر Minecraft **Paper 1.21.11** (Java 21) المستضاف على **MCServerHost**،
يجعل هذا المستودع مركز التحكم والإصدارات والاختبارات وإدارة السيرفر مستقبلًا عبر **SFTP** و**RCON**
باستخدام **GitHub Actions** — بأقل صلاحيات، ودون أي كلمة مرور داخل المستودع، وبدون Self-hosted Runner.

> 🛡️ **الحالة المتحققة في 1 يناير 2027:** نجح اتصال RCON الحي من GitHub Actions، ونفّذ Gemini
> فحصًا للقراءة فقط أعاد عدد اللاعبين وTPS والإصدار وقائمة الإضافات. لا يوجد حتى الآن اتصال SFTP حي موثّق،
> ولا كتابة ملفات أو أوامر إدارية أو تعديل عالم السيرفر؛ بوابة APPLY ما زالت مقفلة.
> الاختبارات المحلية تستخدم Mock، أما نتيجة RCON الحية فتُوثق منفصلة في [docs/RCON.md](docs/RCON.md).

---

## ماذا يفعل النظام الآن؟

| المكون | الحالة |
|---|---|
| فحص وصول TCP لمنفذي SFTP/RCON (المرحلة الأولى + محرك مراقبة) | ✅ Workflow يدوي + مجدول معطّل افتراضيًا ببوابة مزدوجة |
| تصنيف فشل الاتصال (DNS/رفض/مهلة/إعداد) + زمن استجابة + سجل محدود + كبت تنبيهات | ✅ |
| تشخيص سجلات Minecraft مصنّفة (Java/Paper/Plugins/Geyser/Permissions/Config/Connection/Memory) | ✅ على ملفات يزوّدها المشغّل |
| Gemini Planner المحلي الاستشاري | ✅ منفصل عن الوكيل الحي؛ يرسل نتائج سجل محلي فقط |
| Gemini Function Calling عبر GitHub Actions | ✅ اختبار حي ناجح باستخدام `gemini-3.8-flash` وأداة التشخيص المجمّعة |
| SFTP آمن: قارئ فقط + سياسة مسارات + تثبيت بصمة مضيف + Paramiko (loopback مختبَر) | ✅ الاختبارات المحلية ناجحة؛ لم يُثبت اتصال MCServerHost حيًا بعد |
| RCON بقائمة قراءة فقط: `list`, `tps`, `version`, `plugins` | ✅ نجاح حي عبر GitHub Actions؛ الأوامر الأربعة تعمل في التشخيص المجمّع |
| نسخ احتياطي محلي بمانيفست SHA-256 وتحقق واستعادة لوجهة فارغة | ✅ محليًا |
| جرد إضافات: إصدارات/اعتماديات/تعارضات/توافق Paper+Java/هاشات | ✅ محليًا (لا تنزيل أي إضافة) |
| إدارة إعدادات YAML/JSON/Properties: تحقق/مقارنة/Dry Run/Stage/Rollback | ✅ محليًا (لا تعديل إنتاجي) |
| بوابة صلاحيات READ ▸ STAGE ▸ APPLY — الافتراضي READ وAPPLY مقفل ضد البيئة والملفات | ✅ |
| CI عند Push/PR: اختبارات + YAML + مسح أسرار | ✅ |

حدود التحكم الحالية: RCON مصادق عليه للقراءة فقط عبر الأوامر الأربعة المسموحة؛ لا يوجد shell أو RCON حر،
ولا رفع/تعديل/حذف ملفات SFTP، ولا إعادة تشغيل أو تحديث إضافات أو لمس لعالم/بيانات لاعبين أو `/reload`،
ولا دمج PR تلقائي. الكتابة وAPPLY مقفلتان.

---

## بنية المستودع

```text
StarsBoxPvp/
├── .github/workflows/
│   ├── phase1-connectivity-test.yml    ← اختبار وصول المرحلة الأولى (يدوي، محفوظ)
│   ├── readonly-server-manual.yml      ← أدوات RCON/SFTP للقراءة وGemini Function Calling
│   ├── monitor-manual.yml              ← مراقبة يدوية بمحرك المراقبة
│   ├── monitor-scheduled.yml           ← مجدول كل 5 دقائق (معطّل افتراضيًا)
│   └── ci.yml                          ← جودة: اختبارات + YAML + مسح أسرار (Push/PR)
├── src/starsboxpvp/
│   ├── connectivity.py                 ← فحص TCP مصنّف + سجل محدود + كبت تنبيهات
│   ├── monitor.py                      ← CLI المراقبة (يدوي/مجدول ببوابتين)
│   ├── diagnostics.py                  ← تصنيف سجلات إلى تقارير منظمة
│   ├── ai_agent.py                     ← تخطيط Gemini استشاري فقط، بلا أدوات تنفيذ
│   ├── security_gate.py                ← READ / STAGE / APPLY(مقفل)
│   ├── path_policy.py                  ← سياسة مسارات ومنع Traversal
│   ├── sftp_client.py                  ← SFTP Reader + Writer مقفل + بصمة مضيف
│   ├── sftp_paramiko.py                ← Transport حي (مرحلة مستقبلية فقط)
│   ├── rcon_client.py                  ← RCON ببروتوكول كامل وقائمة بيضاء
│   ├── gemini_tools.py                 ← Gemini Function Calling للقراءة فقط
│   ├── tool_orchestrator.py            ← موجّه RCON/SFTP ثابت ومحدود
│   ├── readonly_server.py              ← مدخل CLI/Workflow للقراءة الحية
│   ├── backup_manager.py               ← نسخ SHA-256 + تحقق + استعادة آمنة
│   ├── plugin_manager.py               ← جرد jars وتوافقها وتعارضاتها
│   ├── config_manager.py               ← تحقق/مقارنة/تهيئة إعدادات (Dry Run)
│   └── redaction.py                    ← إخفاء الأسرار من كل المخرجات
├── scripts/
│   ├── phase1/test_connectivity.py     ← سكربت المرحلة الأولى الأصلي (دون تغيير سلوك)
│   ├── security_scan.py                ← مسح أسرار CI
│   └── validate_yaml.py                ← التحقق من YAML الـ Workflows
├── tests/                              ← اختبارات آلية بـ Mock Servers وملفات مؤقتة
├── config/                             ← قوالب توقعات/مخططات (ليست إعدادات إنتاج)
├── docs/                               ← التوثيق العربي الكامل (انظر الفهرس أسفل)
├── reports/
│   └── AUTONOMOUS_ENGINEERING_REPORT.md ← تقرير التدقيقين والنتائج والثغرات المصلحة
├── .env.example                        ← أسماء المتغيرات فقط (لا قيم حقيقية)
├── requirements-dev.txt                ← اعتماديات مثبّتة بالإصدار (PyYAML, Paramiko)
└── README.md
```

---

## الإعداد في GitHub (بسيط، بلا أوامر معقدة)

### 1) أضف متغيرات الاتصال في GitHub

المشروع موجود بالفعل في المستودع والفرع main بعد دمج PR #1. من **Settings ← Secrets and variables ← Actions ← Variables ← New repository variable** أضِف:

| المتغير | المصدر |
|---|---|
| `MC_SFTP_HOST` | مضيف SFTP من لوحة MCServerHost (بدون `http://`) |
| `MC_SFTP_PORT` | منفذ SFTP من اللوحة (قد لا يكون 22) |
| `MC_RCON_HOST` | مضيف RCON من اللوحة |
| `MC_RCON_PORT` | منفذ RCON من اللوحة |

التفاصيل الكاملة (وبوابة المجدول والأسرار المستقبلية) في
[`docs/GITHUB_VARIABLES_AND_SECRETS.md`](docs/GITHUB_VARIABLES_AND_SECRETS.md).

- **لا تضع كلمات مرورًا في Variables أبدًا** — والمرحلة الحالية لا تحتاج أي Secret إطلاقًا.
- `ENABLE_SCHEDULED_CHECKS` غائب افتراضيًا = المجدول معطّل. لا تضِفه إلا عند رغبتك الصريحة.

### 2) شغّل فحص الاتصال يدويًا

**Actions ← Phase 1 — Connectivity Test** (أو **Monitor — Manual connectivity check**) ← **Run workflow**.

- `✓ مفتوح` = المنفذ قابل للوصول TCP من GitHub. السجلات لا تعرض المضيف/المنفذ إطلاقًا.
- أخطاء الإعدادات تسمي المتغير الناقص فقط؛ أخطاء الشبكة مصنّفة (DNS/رفض/مهلة) دون تفاصيل مسرّبة.
- RCON يُغلق فورًا بعد TCP دون أي حزمة — ظهور اتصال قصير في سجل السيرفر متوقع في هذه المرحلة.

### 3) تفعيل المجدول (اختياري)

أضِف Variable باسم `ENABLE_SCHEDULED_CHECKS` وقيمة `true` بالضبط فقط عند الرغبة بفحص كل 5 دقائق.
للبوابات المزدوجة والتفاصيل انظر [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

---

## التشغيل المحلي (اختياري — CI يفعل الأهم تلقائيًا)

```bash
python3 -m pip install -r requirements-dev.txt
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/validate_yaml.py .github/workflows
python3 scripts/security_scan.py
```

أمثلة أدوات (كلها محلية على ملفات تزودها أنت):

```bash
# تشخيص سجل
PYTHONPATH=src python3 -m starsboxpvp.diagnostics /path/to/latest.log


# خطة Gemini استشارية لسجل محلي (تحتاج GEMINI_API_KEY في البيئة)
PYTHONPATH=src python3 -m starsboxpvp.ai_agent /path/to/latest.log

# نسخ احتياطي محلي وتحقق واستعادة
PYTHONPATH=src python3 -m starsboxpvp.backup_manager --root backups create /path/to/files --label before-change
PYTHONPATH=src python3 -m starsboxpvp.backup_manager --root backups verify backups/<name>

# جرد jars محلي
PYTHONPATH=src python3 -m starsboxpvp.plugin_manager --plugins-dir /path/to/plugins --fail-on-error

# مقارنة إعدادات في Dry Run (القيم السرية مقنّعة)
PYTHONPATH=src python3 -m starsboxpvp.config_manager diff old.yml new.yml
```

---

## الأمان باختصار

- لا أسرار داخل المستودع؛ الإعدادات من Variables (غير سرية) والأسرار مستقبلًا من Secrets فقط.
- أقل صلاحيات GitHub (`contents: read`)، ومهلات لكل Job، ومنع تداخل، ولا Artifacts تحمل أسرارًا.
- بوابة READ/STAGE/APPLY: الافتراضي READ، وAPPLY لا يُفتح بمتغير بيئة ولا بملف مستودع إطلاقًا.
- قائمة سماح مسارات تمنع Traversal والمطلق؛ وبصمة مضيف SSH مثبتة ضد MITM؛
  وRCON بأربعة أوامر قراءة فقط؛ ونسخ SHA-256 لا تستبدل أي نسخة؛ وإعدادات بـ Dry Run إجباري.
- ممنوع `/reload` وPlugMan؛ وأي تغيير جوهري مستقبلي بإعادة تشغيل صيانة مجدولة وبعد نسخة احتياطية وموافقة.

التفاصيل: [`docs/SECURITY.md`](docs/SECURITY.md) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## فهرس التوثيق

- [`docs/GEMINI_PLANNER.md`](docs/GEMINI_PLANNER.md) — إعداد مخطط Gemini وحدود استخدامه الاستشاري
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — المعمارية وحدود الثقة
- [`docs/SECURITY.md`](docs/SECURITY.md) — قواعد الأمان وبوابة الصلاحيات
- [`docs/GITHUB_VARIABLES_AND_SECRETS.md`](docs/GITHUB_VARIABLES_AND_SECRETS.md) — كل متغير/سر وخطوات الإعداد
- [`docs/OPERATIONS.md`](docs/OPERATIONS.md) — تشغيل يومي بسيط وتنبيهات ومجدول
- [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) — تشخيص السجلات وحل أعطال الاتصال
- [`docs/RCON.md`](docs/RCON.md) · [`docs/SFTP.md`](docs/SFTP.md) — البروتوكولان وضوابطهما
- [`docs/BACKUP.md`](docs/BACKUP.md) — النسخ والاستعادة والتحقق من التلف
- [`docs/PLUGIN_MANAGEMENT.md`](docs/PLUGIN_MANAGEMENT.md) — جرد الإضافات وتوافقها
- [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) — إدارة الإعدادات محليًا
- [`docs/TESTING.md`](docs/TESTING.md) — خريطة الاختبارات وسيناريوهاتها
- [`docs/PHASES.md`](docs/PHASES.md) · [`docs/ROADMAP.md`](docs/ROADMAP.md) — المراحل وما يلزم الخطوة التالية
- [`reports/AUTONOMOUS_ENGINEERING_REPORT.md`](reports/AUTONOMOUS_ENGINEERING_REPORT.md) — تقرير المهمة والتدقيقين

## الخطوة التالية

1. أضف متغيرات الاتصال الأربعة من لوحة MCServerHost إلى GitHub Variables.
2. شغّل فحص الاتصال اليدوي واحصل على `✓` للمنفذين (أو للمنفذ المطلوب).
3. راجِع النتيجة (آمنة للمشاركة) — عندها فقط تُفتح مرحلة المصادقة للقراءة فقط بموافقة منفصلة:
   بصمة مضيف مثبتة + أسرار + قراءة `latest.log` وأوامر RCON الأربعة الحية مرة واحدة تحت إشراف.

**تم بالفعل تنفيذ قراءة RCON الحية بنجاح.** الخطوة التالية (غير مفعّلة بعد) هي فحص SFTP الحي ثم بناء مسار كتابة مستقل مع نسخ احتياطية وموافقة منفصلة؛ لا تنفّذ أي كتابة من هذا الإصدار.
