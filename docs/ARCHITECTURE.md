# StarsBoxPvp — المعمارية

## نظرة عامة

StarsBoxPvp نظام إدارة عن بُعد لسيرفر Paper 1.21.11 (Java 21) على MCServerHost.
GitHub هو منصة التحكم والإصدارات، والمستودع يحتوي محركات محلية قابلة للاختبار،
وWorkflows محدودة الصلاحية، وبوابة أمان تفصل القراءة عن منفذ RCON typed لا يعمل إلا بتأكيد يدوي.

المبدأ الحاكم: **القراءة الحية متاحة عبر Workflow وGemini؛ واقتراحات الإدارة لا تُنفذ من Gemini. منفذ RCON منفصل يقبل إجراء typed واحدًا بعد موافقة يدوية صريحة. كتابة SFTP ما زالت مقفلة.** نجح الاتصالان الحيان، وأضيف تقرير موحّد
يجمع حالة Paper وTPS والسجل وجرد الإضافات دون كشف أسطر السجل أو هويات اللاعبين.

## مخطط التدفق

```text
                         ┌────────────────────────────────────────────┐
                         │              GitHub Actions                │
                         │                                            │
  Push / PR ───────────► │  ci.yml: compile + unittest + YAML + scan  │
                         │                                            │
  Run workflow (يدوي) ─► │  readonly-server-manual.yml: RCON/SFTP    │
                         │  Gemini Function Calling + typed proposals│
                         │  phase1-connectivity-test.yml (محفوظة)    │
                         │  monitor-manual.yml                      │
                         │        │                                   │
  Schedule كل 5 دقائق ─► │  monitor-scheduled.yml                     │
  (معطلة افتراضيًا)      │        │  بوابة ENABLE_SCHEDULED_CHECKS     │
                         └────────┼───────────────────────────────────┘
                                  │ env من vars.* فقط (بدون قيم مطبوعة)
                                  ▼
                         ┌────────────────────────────────────────────┐
                         │        starsboxpvp.connectivity            │
                         │  TCP فقط: DNS / رفض / مهلة / مفتوح + زمن   │
                         │  + سجل محدود + كبت تنبيهات مكررة           │
                         └────────────────────────────────────────────┘
                                  │  (لا مصادقة، لا أوامر، لا ملفات)

  ملفات يزوّدها المشغّل محليًا (سجل، إعدادات، jars، ملفات للنسخ)
                                  │
        ┌─────────────────────────┼─────────────────────────┐
        ▼                         ▼                         ▼
   diagnostics            config_manager            plugin_manager
   تصنيف structured      validate/diff/stage     جرد jars + hashes
   findings               dry-run إلزامي          + توافق Paper/Java
        │
        ▼
   ai_agent (اختياري) ──► Gemini API
   تقرير محلي فقط         خطة استشارية JSON
   لا أدوات/لا تنفيذ      تحقق Evidence قبل العرض
        │                         │                         │
        └─────────────────────────┴─────────────────────────┘
                                  ▼
                         backup_manager (محلي) + remote_plugin_backup (AES-256-GCM)
                    SHA-256 manifest + verify + restore آمن
                                  ▼
                    security_gate: READ ▸ STAGE ▸ APPLY(مقفل)

  اتصال حي موثّق (RCON قراءة فقط):
        GeminiReadOnlyAgent ──► ReadOnlyToolRouter ──► RconClient
        diagnose_server ──► list + tps + version + plugins

  مسار تنفيذ RCON (يدوي فقط، proposal واحد):
        approved-rcon-action.yml
            └─► approved_rcon_action.py
                  └─► ApprovedRconExecutor
                        ├─► verify digest / expiry / approval ID
                        ├─► SafetyGate APPLY + exact rcon/<action>
                        └─► RconClient._execute_packet_command

  مسار SFTP الحي (قراءة فقط، ببصمة SSH مثبتة):
        SftpReader ──► ParamikoSftpTransport ──► logs/latest.log / plugins JAR inventory
```

## المكونات (src/starsboxpvp)

| الملف | المسؤولية | يتصل بالسيرفر؟ |
|---|---|---|
| `connectivity.py` | فحص TCP وتصنيف الفشل وقياس الزمن وإخفاء قيم الاتصال | TCP فقط (منافذ) |
| `monitor.py` | CLI المراقبة اليدوي/المجدول + سجل محدود + كبت التنبيهات + ملخص GitHub | عبر connectivity فقط |
| `diagnostics.py` | تصنيف سجلات Minecraft إلى Findings منظمة بأدلة وخطورة وحلول وتحقق | لا |
| `ai_agent.py` | إرسال Findings محلية محدودة إلى Gemini لإنتاج توصيات استشارية متحققة الأدلة | Google API فقط؛ لا اتصال بالسيرفر ولا أدوات تنفيذ |
| `gemini_tools.py` | Gemini Function Calling للقراءة وإنشاء اقتراح إداري ببصمة موافقة؛ لا تنفيذ | Google API مع RCON/SFTP للقراءة؛ الاقتراح لا يرسل أوامر |
| `tool_orchestrator.py` | موجّه قراءة + إعداد اقتراحات إدارية typed دون تنفيذ | العملاء لعمليات القراءة؛ الاقتراح لا يتصل بالسيرفر |
| `readonly_server.py` | مدخل Workflow يهيئ عميل RCON أو SFTP أو كليهما للتقرير الموحّد، ويغلق الاتصال بعد القراءة | SFTP وRCON عند التشغيل اليدوي أو Push marker |
| `action_proposals.py` | قائمة أوامر إدارية typed، تحقق المدخلات، بصمة SHA-256 ورمز موافقة وانتهاء خلال 30 دقيقة | لا |
| `approved_rcon_executor.py` | تحقق الاقتراح والبصمة والموافقة، ثم إرسال أمر واحد مع حجب الرد الخام | RCON بعد Gate فقط |
| `approved_rcon_action.py` | CLI يقرأ مدخلات `workflow_dispatch` من event file ولا يطبعها | RCON فقط بعد التأكيد |
| `security_gate.py` | بوابة READ/STAGE/APPLY؛ APPLY مقفل ولا يُفتح من البيئة | لا |
| `path_policy.py` | سياسة مسارات نسبية بقائمة سماح ومنع Path Traversal | لا |
| `sftp_client.py` | قارئ SFTP للقراءة فقط + كاتب معطّل + بصمة مضيف SHA256 | لا (Transport واجهة) |
| `sftp_paramiko.py` | Transport فعلي عبر Paramiko مع تثبيت مفتاح المضيف | اتصال إنتاجي حي ناجح للقراءة |
| `rcon_client.py` | واجهة RCON العامة للقراءة فقط؛ primitive داخلي يستخدمه المنفذ المعتمد | قراءة حية؛ إرسال typed يدوي من executor منفصل |
| `backup_manager.py` | نسخ محلي بمانيفست SHA-256 وتحقق واستعادة لهدف فارغ | لا |
| `remote_plugin_backup.py` | يقرأ JARs وملفات إعداد Plugins ثابتة عبر SFTP، ثم يشفر ZIP في الذاكرة بـAES-256-GCM ويختبر SHA-256 | SFTP read-only؛ لا يكتب على الخادم |
| `plugin_manager.py` | جرد jars محليًا: إصدارات، اعتماديات، تعارضات، توافق، Hash | لا (لا تنزيل) |
| `config_manager.py` | تحقق/مقارنة/تهيئة (stage) لملفات YAML/JSON/Properties مع Dry Run | لا |
| `redaction.py` | إخفاء الأسرار من النصوص والتقارير قبل الطباعة/الحفظ | لا |

## حدود الثقة (Trust boundaries)

- **البيئة/الأسرار:** كلمات مرور RCON وSFTP تُستخدم حاليًا للقراءة الحية؛ كلها تأتي من GitHub Secrets إلى
  متغيرات بيئة العملية فقط؛ لا تُطبع ولا تُلتقط في Artifacts ولا تُحفظ في ملفات المستودع.
- **Variables:** المضيف والمنفذ ومعلومات غير حساسة فقط، ومع ذلك لا يطبعها الكود أبدًا.
- **بوابة الأمان:** مستويات الصلاحية كائنات وقت تشغيل في الكود؛ لا يمكن لملف داخل المستودع
  ولا لمتغير بيئة رفع المستوى إلى APPLY.
- **مسارات الخادم:** كل مسار SFTP/تهيئة يمر بسياسة قائمة سماح نسبية ترفض `..` والمطلق.
- **Gemini Planner:** لا يستقبل إلا Findings منظمة من سجل محلي محدود الحجم؛ المفتاح في البيئة/Secret فقط، ومحتوى السجل غير موثوق. لا أدوات ولا أوامر ولا صلاحية لتجاوز SafetyGate.
- **Tool Router:** لا يقبل إلا أسماء أدوات حرفية وحقولًا محددة؛ كل قراءة تمر عبر SafetyGate، وقراءة الملفات محدودة بـ 64 KiB وتُنقّح فيها الأسرار قبل الإرجاع. لا يوجد dispatch إلى shell أو أدوات كتابة.
- **ملفات المشغّل المحلية:** السجلات والإعدادات وjars تُقرأ محليًا فقط، وتُعامل كبيانات غير موثوقة
  (من حيث الحجم والبنية) حتى عند إنشاء التقارير.

## Workflows

| Workflow | التشغيل | الاتصال بالسيرفر | الأسرار |
|---|---|---|---|
| `phase1-connectivity-test.yml` | يدوي فقط | TCP فقط (سكربت المرحلة الأولى المحفوظ) | لا شيء |
| `monitor-manual.yml` | يدوي فقط | TCP فقط عبر محرك المراقبة | لا شيء |
| `monitor-scheduled.yml` | كل 5 دقائق · معطلة افتراضيًا | TCP فقط عند `ENABLE_SCHEDULED_CHECKS=true` صراحة | لا شيء |
| `readonly-server-manual.yml` | يدوي أو Push لملف الطلب المحدد | RCON وSFTP للقراءة؛ Gemini Function Calling واقتراحات فقط | أسرار الخدمة المطلوبة فقط في الخطوة المحددة |
| `approved-rcon-action.yml` | يدوي فقط على `main` مع proposal/digest/approval ID وتأكيد checkbox | أمر RCON typed واحد فقط | `MC_RCON_PASSWORD` في خطوة التنفيذ وحدها |
| `encrypted-plugin-backup.yml` | يدوي فقط مع تأكيد صريح | SFTP قراءة فقط؛ يرفع Artifact مشفّرًا فقط | `MC_SFTP_PASSWORD` و`STARSBOX_BACKUP_ENCRYPTION_KEY` |
| `ci.yml` | Push/PR | لا شيء (Mock وملفات مؤقتة) | لا شيء |

كل Workflows: `permissions: contents: read`، و`timeout-minutes` محدد، و`concurrency` تمنع التداخل
(أو تلغي عند Push/PR في CI)، وتعمل على `ubuntu-latest` فقط.

## قرارات تصميم أساسية

- **Phase 1 مجمّدة كما هي:** سكربت `scripts/phase1/test_connectivity.py` لم يُعدّل سلوكه؛
  محرك المراقبة الجديد مستقل عنه لتجنب كسر اختبار مقبول.
- **Python stdlib أولًا:** المراقبة والاتصال والنسخ تعمل دون اعتماديات؛ PyYAML 6.0.5
  وParamiko 5.1.0 (مع اعتمادياته الانتقالية المثبتة) لقراءة SFTP الحية،
  وقد أُعيد التحقق من توافقها فعليًا في 2026-12-31 (انظر ملحق التقرير الهندسي).
- **فصل القراءة عن الكتابة:** `SftpReader` منفصل عن `SftpWriter` المعطّل. واجهة RCON العامة لا تقبل إلا أربعة أوامر قراءة بلا وسائط؛ منفذ الإدارة المنفصل يعيد بناء أمر typed بعد موافقة بشرية من Workflow مستقل.
- **لا حذف تكتيكي:** الأدوات لا تحذف إلا مجلد نسخة ناقصة أنشأته هي داخل جذر النسخ،
  ولا تستعيد فوق محتوى موجود إطلاقًا.
