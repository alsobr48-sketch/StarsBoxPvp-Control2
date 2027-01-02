# StarsBoxPvp-Control2

# StarsBoxPvp

نظام تحكم ومراقبة آمن لسيرفر Minecraft **Paper 1.21.11** (Java 21) المستضاف على **MCServerHost**،
يجعل هذا المستودع مركز التحكم والإصدارات والاختبارات وإدارة القراءة الحية للسيرفر عبر **RCON** و**SFTP**
باستخدام **GitHub Actions** — بأقل صلاحيات، ودون أي كلمة مرور داخل المستودع، وبدون Self-hosted Runner.

> 🛡️ **الحالة المتحققة في 1 يناير 2027:** نجح RCON وSFTP حيًا عبر GitHub Actions؛
> التقرير الموحّد يجمع حالة Paper وTPS والسجل وإصدارات الإضافات، مع إخفاء هويات اللاعبين وأسطر السجل.
> القراءة فقط مفعّلة؛ لم نرفع أو نعدّل أو نحذف ملفات الإنتاج، ولم ننفذ أوامر إدارية أو نلمس العالم.

---

## ماذا يفعل النظام الآن؟

| المكون | الحالة |
|---|---|
| فحص وصول TCP لمنفذي SFTP/RCON (المرحلة الأولى + محرك مراقبة) | ✅ Workflow يدوي + مجدول معطّل افتراضيًا ببوابة مزدوجة |
| تصنيف فشل الاتصال (DNS/رفض/مهلة/إعداد) + زمن استجابة + سجل محدود + كبت تنبيهات | ✅ |
| تشخيص سجلات Minecraft مصنّفة (Java/Paper/Plugins/Geyser/Permissions/Config/Connection/Memory) | ✅ على ملفات يزوّدها المشغّل |
| Gemini Planner المحلي الاستشاري | ✅ منفصل عن الوكيل الحي؛ يرسل نتائج سجل محلي فقط |
| Gemini Function Calling عبر GitHub Actions | ✅ قراءة حية + اقتراحات RCON وSFTP config typed؛ Gemini يقترح فقط، والتطبيق اليدوي لـSFTP مستقل |
| SFTP آمن: قارئ + اقتراح YAML + تطبيق ملف واحد يدويًا + Artifact تراجع مشفّر + استعادة مشروطة بالبصمات | ✅ المسار اليدوي منفصل، دون كتابة عامة أو تلقائية |
| RCON | ✅ قراءة عامة بأربعة أوامر؛ منفذ typed منفصل لأوامر إدارية محددة بعد موافقة يدوية |
| تقرير موحد RCON + SFTP: صحة Paper والسجل وإصدارات الإضافات | ✅ أداة `server.full_diagnostics` نجحت حيًا وعبر اختبارات CI |
| نسخ احتياطي: محلي SHA-256 + نسخة Plugins مشفّرة AES-256-GCM + استعادة staging | ✅ نسخة إنتاجية تحققت + أداة استعادة محلية آمنة قيد CI |
| جرد إضافات: إصدارات/اعتماديات/تعارضات/توافق Paper+Java/هاشات | ✅ محليًا (لا تنزيل أي إضافة) |
| إدارة إعدادات YAML/JSON/Properties: تحقق/مقارنة/Dry Run/Stage/Rollback | ✅ محليًا (لا تعديل إنتاجي) |
| بوابة صلاحيات READ ▸ STAGE ▸ APPLY — الافتراضي READ؛ RCON وSFTP APPLY محصوران في Workflows يدوية typed ومؤكدة | ✅ |
| CI عند Push/PR: اختبارات + YAML + مسح أسرار | ✅ |

حدود التحكم الحالية: Gemini لا يطبّق تغييرات؛ يقدم اقتراح YAML typed فقط. يستطيع المالك تشغيل Workflow مستقل لتطبيق ملف إعداد YAML واحد بعد إدخال الاقتراح وبصمته ورمز الموافقة وتحديد `confirm_apply=true`. قبل الكتابة يُرفع Artifact مشفّر للملف الأصلي لمدة 7 أيام، وتوجد استعادة يدوية منفصلة مشروطة بمطابقة بصمة الملف الحالية مع النسخة المطبقة. لا يوجد shell أو RCON حر أو كتابة SFTP عامة. لا إعادة تشغيل أو `/reload` أو PlugMan.

---

## بنية المستودع

```text
StarsBoxPvp/
├── .github/workflows/
│   ├── phase1-connectivity-test.yml    ← اختبار وصول المرحلة الأولى (يدوي، محفوظ)
│   ├── readonly-server-manual.yml      ← أدوات RCON/SFTP للقراءة وGemini Function Calling
│   ├── monitor-manual.yml              ← مراقبة يدوية بمحرك المراقبة
│   ├── monitor-scheduled.yml           ← مجدول كل 5 دقائق (معطّل افتراضيًا)
│   ├── encrypted-plugin-backup.yml     ← نسخة Plugins مشفّرة AES-256-GCM (يدوي)
│   ├── approved-rcon-action.yml        ← تنفيذ RCON typed بموافقة يدوية منفصلة
│   ├── approved-sftp-config-action.yml  ← تطبيق/استعادة ملف YAML واحد بعد موافقة ونسخة مشفرة
│   └── ci.yml                          ← جودة: اختبارات + YAML + مسح أسرار (Push/PR)
├── src/starsboxpvp/
│   ├── connectivity.py                 ← فحص TCP مصنّف + سجل محدود + كبت تنبيهات
│   ├── monitor.py                      ← CLI المراقبة (يدوي/مجدول ببوابتين)
│   ├── diagnostics.py                  ← تصنيف سجلات إلى تقارير منظمة
│   ├── ai_agent.py                     ← تخطيط Gemini استشاري لسجلات محلية
│   ├── config_edit_proposals.py       ← اقتراح وإعادة بناء YAML scalar ببصمات ومراجعة
│   ├── config_edit_executor.py         ← تطبيق/تراجع ملف واحد مع نسخة AES-256-GCM
│   ├── config_edit_action.py           ← CLI منفصل لمدخل Workflow اليدوي
│   ├── action_proposals.py             ← اقتراح أوامر إدارية محددة ببصمة موافقة
│   ├── approved_rcon_executor.py       ← إعادة التحقق ثم تنفيذ اقتراح RCON واحد
│   ├── approved_rcon_action.py         ← مدخل Workflow يدوي يقرأ event inputs
│   ├── security_gate.py                ← READ / STAGE / APPLY(مقفل)
│   ├── path_policy.py                  ← سياسة مسارات ومنع Traversal
│   ├── sftp_client.py                  ← SFTP Reader + Writer مقفل + بصمة مضيف
│   ├── sftp_paramiko.py                ← Transport Paramiko مع تثبيت مفتاح المضيف (اتصال حي ناجح)
│   ├── rcon_client.py                  ← RCON؛ API قراءة + primitive داخلي للمنفذ الموافق عليه
│   ├── gemini_tools.py                 ← Gemini Function Calling للقراءة فقط
│   ├── tool_orchestrator.py            ← موجّه RCON/SFTP ثابت ومحدود + اقتراحات إدارية فقط
│   ├── readonly_server.py              ← مدخل CLI/Workflow للقراءة الحية
│   ├── backup_manager.py               ← نسخ محلي SHA-256 + تحقق + استعادة آمنة
│   ├── remote_plugin_backup.py         ← SFTP read-only + نسخة Plugins مشفّرة AES-256-GCM
│   ├── restore_plugin_backup.py       ← تحقق وفك تشفير واستعادة محلية إلى staging فقط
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

## إعداد GitHub والتشغيل الحي

إعداد RCON وGemini موجود ويعمل في وضع القراءة فقط. لا تعِد إنشاء الأسرار الموجودة ولا تنسخ قيمها إلى المستودع أو المحادثة.

### 1) Variables (غير سرية)

افتح **Settings ← Secrets and variables ← Actions ← Variables**.

| المتغير | متى تحتاجه |
|---|---|
| `MC_RCON_HOST` | مطلوب لفحص RCON الحي |
| `MC_RCON_PORT` | مطلوب لفحص RCON الحي؛ استخدم منفذ RCON الذي أعطته لوحة MCServerHost، وليس منفذ اللاعبين |
| `GEMINI_MODEL` | اختياري؛ الافتراضي `gemini-3.8-flash` |
| `MC_SFTP_HOST` | عند إعداد SFTP |
| `MC_SFTP_PORT` | عند إعداد SFTP |
| `MC_SFTP_USERNAME` | عند إعداد SFTP |
| بصمة SFTP | مثبتة في `config/sftp_host_key_sha256.txt` ويحمّلها Workflow تلقائيًا |
| `ENABLE_SCHEDULED_CHECKS` | اختياري؛ اتركه غائبًا لتعطيل المراقبة المجدولة |

### 2) Secrets (سرية)

من **Settings ← Secrets and variables ← Actions ← Secrets**.

| السر | الاستخدام |
|---|---|
| `MC_RCON_PASSWORD` | مصادقة RCON لأدوات القراءة المسموحة |
| `GEMINI_API_KEY` | Gemini Function Calling والتشخيص الحي |
| `MC_SFTP_PASSWORD` | قراءة السجل وجرد ملفات الإضافات والتقرير الموحّد |
| `STARSBOX_BACKUP_ENCRYPTION_KEY` | مفتاح Base64 بطول 32 بايت لنسخ Plugins وArtifact تراجع ملف الإعداد الواحد (AES-256-GCM) |

لا تضع أي قيمة سرية في README أو ملفات المشروع. لا تحتاج إلى تغيير الأسرار التي تعمل حاليًا.

### 3) فحص حالة السيرفر الحية

افتح **Actions ← StarsBoxPvp — Manual read-only server tools ← Run workflow** ثم اختر:

- `server.full_diagnostics`: تقرير كامل واحد يجمع RCON وSFTP؛ عدد اللاعبين دون أسماء، TPS، Paper، تحذيرات السجل خارج نطاق Bedrock، وإصدارات JAR.
- `server.diagnostics`: فحص RCON فقط؛ و`server.players` أو `server.tps` أو `server.version` أو `server.plugins`: قراءات منفردة.
- `ai.ask`: سؤال طبيعي يوجهه Gemini إلى أدوات القراءة المسموحة، ويمكنه استدعاء التقرير الكامل.
  
يمكن لـChatGPT بدء فحص RCON مباشر عبر `RCON_DIAGNOSTICS_DIRECT`، أو تشغيل التقرير الموحّد عبر `FULL_SERVER_DIAGNOSTICS_DIRECT` بتحديث `.github/trigger-gemini-readonly.txt`؛ كلاهما لا يحتاج إلى Gemini.

**آخر تقرير موحّد حي:** [Actions run #53193296014](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53193296014). أعاد لاعبًا واحدًا، TPS ‏20.0/20.0/20.0، Paper 1.21.11-133، و12 إضافة خارج النطاق المستبعد. فحص 322 سطرًا وأظهر تحذير Java واحدًا عند السطر 205 دون Stack Trace يثبت سببه. **CI:** [202 اختبارًا ناجحًا في run #53193484658](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53193484658).

### 4) فحص TCP القديم (اختياري)

**Phase 1 — Connectivity Test** و**Monitor — Manual connectivity check** يفحصان فتح المنفذ فقط. لا يصادقان عبر RCON ولا ينفذان أوامر؛ نجاحهما لا يغني عن `server.diagnostics`.

### 5) فحص SFTP الحي

نجح اتصال SFTP الحي ببصمة SSH المثبتة، ونجحت قراءة `logs/latest.log` وجرد ملفات JAR. بصمة المضيف مثبتة في `config/sftp_host_key_sha256.txt`، وكلمة مرور SFTP موجودة في GitHub Secrets. راجع [docs/SFTP.md](docs/SFTP.md) و[docs/GITHUB_VARIABLES_AND_SECRETS.md](docs/GITHUB_VARIABLES_AND_SECRETS.md) لتفاصيل التشغيل.

---

## استعادة نسخة Plugins مشفّرة إلى staging محلي

بعد تنزيل `StarsBoxPvp-plugins.sbx` من Artifact، يمكن فكها محليًا بأداة الاستعادة المضافة. الأداة لا تتصل بخادم الإنتاج، وتتطلب وجهة جديدة غير موجودة، وتكتب الملفات بصلاحيات `0600` والمجلدات بصلاحيات `0700`. لا تنفذ هذه الأداة رفعًا أو تطبيقًا على السيرفر.

```bash
read -rsp 'Encryption key: ' STARSBOX_BACKUP_ENCRYPTION_KEY; echo; export STARSBOX_BACKUP_ENCRYPTION_KEY
PYTHONPATH=src python3 -m starsboxpvp.restore_plugin_backup \\
  --input /path/to/StarsBoxPvp-plugins.sbx \\
  --destination ./restore-staging \\
  --confirm
```

راجع محتويات مجلد staging يدويًا قبل أي إجراء نشر منفصل.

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

- لا أسرار داخل المستودع؛ قيم الاتصال غير السرية في Variables، ومفاتيح/كلمات المرور المستخدمة حاليًا في GitHub Secrets فقط.
- أقل صلاحيات GitHub؛ Workflows النسخ/التراجع تستخدم `actions: read` لتنزيل Artifact فقط، ومهلات ومنع تداخل، ولا Artifacts بنصوص إعدادات مكشوفة؛ نسخة الإعداد مفاتيحها محمية بتشفير AES-256-GCM.
- بوابة READ/STAGE/APPLY: الافتراضي READ، وAPPLY لا يُفتح بمتغير بيئة ولا بملف مستودع إطلاقًا.
- قائمة سماح مسارات تمنع Traversal والمطلق؛ وبصمة مضيف SSH مثبتة ضد MITM؛
  وRCON بأربعة أوامر قراءة فقط؛ ونسخ SHA-256 لا تستبدل أي نسخة؛ وإعدادات بـ Dry Run إجباري.
- ممنوع `/reload` وPlugMan؛ وأي تغيير جوهري مستقبلي بإعادة تشغيل صيانة مجدولة وبعد نسخة احتياطية وموافقة.

التفاصيل: [`docs/SECURITY.md`](docs/SECURITY.md) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## فهرس التوثيق

- [`docs/GEMINI_PLANNER.md`](docs/GEMINI_PLANNER.md) — إعداد Gemini للقراءة والتشخيص
- [`docs/AGENT_MANAGEMENT.md`](docs/AGENT_MANAGEMENT.md) — اقتراحات StarsAgent الإدارية، قائمة الأوامر والموافقة اليدوية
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

## تشغيل إجراء إداري عبر StarsAgent

1. افتح [Workflow القراءة وGemini](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/workflows/readonly-server-manual.yml)، اختر `ai.ask` واطلب اقتراحًا محددًا من القائمة.
2. انسخ كائن `proposals[0]` كاملًا ومعه `approval_digest` و`approval_id`.
3. افتح [Workflow التنفيذ اليدوي لـRCON](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/workflows/approved-rcon-action.yml)، أدخل البيانات كما هي وراجع الأمر، ثم اختر `confirm_apply=true` فقط لتنفيذه.

منفذ RCON يرفض الاقتراح المعدّل أو المنتهي، ولا يقبل إلا أمرًا يعاد بناؤه من القائمة typed. أما SFTP فله Workflow منفصل لملف إعداد YAML واحد: يُنشئ النسخة المشفّرة ويرفعها أولًا، ثم يتحقق من الاقتراح والملف الحي قبل الاستبدال الذري وبعده. الاستعادة اليدوية لا تستبدل أي تعديل أحدث غير مطابق للبصمة.

راجع [دليل إدارة StarsAgent](docs/AGENT_MANAGEMENT.md) و[خارطة الطريق](docs/ROADMAP.md).
