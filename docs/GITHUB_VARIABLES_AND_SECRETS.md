# StarsBoxPvp — كل GitHub Variables وSecrets والغرض منها

## Variables (غير سرية)

مكان الإضافة: المستودع ← Settings ← Secrets and variables ← Actions ← Variables.

| الاسم | الاستخدام |
|---|---|
| `MC_SFTP_HOST` | مضيف SFTP من لوحة MCServerHost |
| `MC_SFTP_PORT` | منفذ SFTP من اللوحة |
| `MC_SFTP_USERNAME` | اسم مستخدم SFTP من اللوحة |
| `MC_RCON_HOST` | مضيف RCON من اللوحة |
| `MC_RCON_PORT` | منفذ RCON من اللوحة |
| `ENABLE_SCHEDULED_CHECKS` | اختياري؛ لا تضبطه إلى `true` إلا إذا أردت تفعيل فحوص TCP المجدولة |
| `GEMINI_MODEL` | اختياري؛ معرّف نموذج Gemini، والافتراضي `gemini-3.8-flash` |

## Secrets (سرية)

تُقرأ أسرار الاتصال فقط في الخطوة التي تحتاجها؛ `STARSBOX_BACKUP_ENCRYPTION_KEY` مخصص لنسخ Plugins المشفّر ولا يستخدمه CI أو أدوات التشخيص.

| الاسم | الاستخدام |
|---|---|
| `MC_SFTP_PASSWORD` | كلمة مرور SFTP لأدوات قراءة السجل وجرد JAR و`server.full_diagnostics` وبقية أدوات SFTP المصرح بها |
| `MC_RCON_PASSWORD` | كلمة مرور RCON للقراءات المنفردة و`server.diagnostics` و`server.full_diagnostics` وGemini Function Calling |
| `STARSBOX_BACKUP_ENCRYPTION_KEY` | مفتاح Base64 عشوائي 32 بايت؛ يُستخدم فقط في Workflow النسخ المشفّر لملفات Plugins الثابتة |
| `GEMINI_API_KEY` | مفتاح Google AI Studio لوضع `ai.ask` وطلب التشخيص الذي يطلقه ChatGPT؛ يحوّله Workflow إلى ملف مؤقت داخل Runner |

أضفها من Settings ← Secrets and variables ← Actions ← Secrets. لا تضعها في Variables أو ملفات المستودع أو المحادثة. لا تُنشأ قيمة السر تلقائيًا؛ عند تشغيل `ai.ask` ينشئ Workflow ملفًا مؤقتًا في `$RUNNER_TEMP/gemini_api_key.txt` بصلاحية `600`، يقرأه البرنامج ثم يحذفه عند انتهاء الخطوة.

## نتيجة فحص SFTP الأخير

الاتصال الحي عبر SFTP نجح، وقراءة `logs/latest.log` وجرد ملفات JAR يعملان. البصمة مثبتة في
`config/sftp_host_key_sha256.txt`، وطريقة الاكتساب TOFU ولم يؤكدها MCServerHost من قناة مستقلة.
التقرير الموحد الحي [run #53193296014](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53193296014)
قرأ 322 سطرًا؛ أعاد 299 INFO و22 WARN وسطر UNKNOWN واحد. عُرض تحذير Java غير المرتبط بـBedrock
دون إظهار أي سطر أصلي أو بيانات لاعبين.

## طريقة تشغيل القراءة الحية

1. أضف Variables الخاصة بالخدمة التي تريد استخدامها فقط.
2. أدوات SFTP تستخدم بصمة SSH المثبتة في `config/sftp_host_key_sha256.txt`؛ لا تُستخرج بصمة جديدة تلقائيًا في كل تشغيل.
3. أضف Secret الخاص بالخدمة المختارة فقط.
4. افتح Actions ← `StarsBoxPvp — Manual read-only server tools` ← Run workflow.
5. اختر `server.full_diagnostics` للتقرير الحي الموحّد الذي يحتاج بيانات RCON وSFTP، أو `server.diagnostics` لفحص RCON وحده. وتبقى أدوات SFTP الأخرى منفصلة حسب الحاجة.
6. لاختيار `ai.ask`، أضف `GEMINI_API_KEY` وأسرار/Variables خدمة واحدة على الأقل (RCON أو SFTP)، ثم اكتب سؤالك.
7. يتوفر push-trigger مخصص عند تحديث `.github/trigger-gemini-readonly.txt`؛ من أوضاعه `RCON_DIAGNOSTICS_DIRECT` و`SFTP_LOG_DIAGNOSTICS_DIRECT` و`SFTP_JAVA_WARNING_DIAGNOSTICS_DIRECT` و`FULL_SERVER_DIAGNOSTICS_DIRECT` للتقرير الموحّد دون Gemini. أوضاع Gemini الأخرى تبقى قراءة فقط. لا تضع أسرارًا أو أسماء لاعبين في الملف.

## متغيرات داخلية

- `PYTHONPATH=src` يضبطه Workflow.
- `SELECTED_TOOL` و`SELECTED_PATH` يملؤهما إدخال التشغيل اليدوي.
- `GH_TOKEN` يوفره GitHub مؤقتًا لتنزيل مصدر المستودع؛ لا يُطبع.

## قيود

- المهمة اليدوية للتشخيص تقبل أدوات قراءة محددة؛ لا يوجد shell أو RCON حر أو كتابة SFTP. Workflow النسخ المنفصل لا يكتب على الخادم؛ يقرأ ملفات Plugins المحددة ويشفّرها قبل رفع Artifact.
- `server.read_file` يقبل مسارًا مسموحًا فقط، بحد إخراج 64 KiB، مع تنقيح أنماط الأسرار.
- لا ترفع المهمة ملفات أو artifacts، لكن نتيجة التشغيل تظهر في سجل GitHub Actions؛ لا تختَر ملفات تحوي بيانات حساسة غير لازمة.
- وضع `ai.ask` يستخدم Gemini Function Calling، لكن الوظائف المعلنة تتضمن القراءة فقط وتُمرّر عبر `ReadOnlyToolRouter` و`SafetyGate`. لا توجد دوال كتابة أو shell.
- أداة `server.players` تعيد عدد اللاعبين فقط وتحجب الأسماء لأن سجل Actions في هذا المستودع ليس قناة خاصة.
- خادم MCServerHost المجاني قد ينام بعد خلوه من اللاعبين؛ RCON لا يوقظه. شغّل السيرفر قبل طلب فحص حي.