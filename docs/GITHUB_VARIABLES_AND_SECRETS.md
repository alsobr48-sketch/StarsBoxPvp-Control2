# StarsBoxPvp — كل GitHub Variables وSecrets والغرض منها

## Variables (غير سرية)

مكان الإضافة: المستودع ← Settings ← Secrets and variables ← Actions ← Variables.

| الاسم | الاستخدام |
|---|---|
| `MC_SFTP_HOST` | مضيف SFTP من لوحة MCServerHost |
| `MC_SFTP_PORT` | منفذ SFTP من اللوحة |
| `MC_SFTP_USERNAME` | اسم مستخدم SFTP من اللوحة |
| `MC_SFTP_HOST_KEY_SHA256` | بصمة SSH موثوقة بصيغة `SHA256:...`؛ لا تخمّنها ولا تقبل بصمة غير متحققة |
| `MC_RCON_HOST` | مضيف RCON من اللوحة |
| `MC_RCON_PORT` | منفذ RCON من اللوحة |
| `ENABLE_SCHEDULED_CHECKS` | اختياري؛ لا تضبطه إلى `true` إلا إذا أردت تفعيل فحوص TCP المجدولة |
| `GEMINI_MODEL` | اختياري؛ معرّف نموذج Gemini، والافتراضي `gemini-3.8-flash` |

## Secrets (سرية)

تُقرأ هذه القيم فقط بواسطة `readonly-server-manual.yml` عند اختيار الأداة المقابلة. لا تستخدمها CI أو مهام TCP.

| الاسم | الاستخدام |
|---|---|
| `MC_SFTP_PASSWORD` | كلمة مرور حساب SFTP لأدوات `server.latest_log_diagnostics` و`server.plugin_files` و`server.read_file` |
| `MC_RCON_PASSWORD` | كلمة مرور RCON لأدوات `server.players` و`server.tps` و`server.version` و`server.plugins` و`server.diagnostics` وكذلك Gemini Function Calling |
| `GEMINI_API_KEY` | مفتاح Google AI Studio لوضع `ai.ask` وطلب التشخيص الذي يطلقه ChatGPT؛ يحوّله Workflow إلى ملف مؤقت داخل Runner |

أضفها من Settings ← Secrets and variables ← Actions ← Secrets. لا تضعها في Variables أو ملفات المستودع أو المحادثة. لا تُنشأ قيمة السر تلقائيًا؛ عند تشغيل `ai.ask` ينشئ Workflow ملفًا مؤقتًا في `$RUNNER_TEMP/gemini_api_key.txt` بصلاحية `600`، يقرأه البرنامج ثم يحذفه عند انتهاء الخطوة.

## نتيجة فحص SFTP الأخير

المحاولة المباشرة [run #53184949477](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53184949477)
لم تصل إلى خادم SSH لأن الحقول الخمسة التالية كانت فارغة على GitHub Runner:
`MC_SFTP_HOST`, `MC_SFTP_PORT`, `MC_SFTP_USERNAME`, `MC_SFTP_HOST_KEY_SHA256`,
وSecret `MC_SFTP_PASSWORD`. يجب تعبئتها من بيانات MCServerHost الفعلية؛ لا تُرسل أي سر في المحادثة.

## طريقة تشغيل القراءة الحية

1. أضف Variables الخاصة بالخدمة التي تريد استخدامها فقط.
2. لأدوات SFTP، احصل على بصمة SSH من قناة موثوقة، وتأكد منها قبل إضافتها.
3. أضف Secret الخاص بالخدمة المختارة فقط.
4. افتح Actions ← `StarsBoxPvp — Manual read-only server tools` ← Run workflow.
5. اختر أداة واحدة. `server.diagnostics` يجمع عدد اللاعبين فقط وTPS والإصدار والإضافات عبر RCON؛ استخدم `server.read_file` فقط لمسار نسبي ضمن allowlist.
6. لاختيار `ai.ask`، أضف `GEMINI_API_KEY` وأسرار/Variables خدمة واحدة على الأقل (RCON أو SFTP)، ثم اكتب سؤالك.
7. يوجد push-trigger مخصص عند تحديث `.github/trigger-gemini-readonly.txt`: `RCON_DIAGNOSTICS_DIRECT` لفحص RCON مباشر، و`SFTP_LOG_DIAGNOSTICS_DIRECT` لقراءة latest.log وتشخيصه دون Gemini، و`GEMINI_HEALTH_CHECK` لاختبار Gemini دون السيرفر؛ وأي نص آخر يرسل كسؤال قراءة فقط إلى Gemini. تشخيص SFTP يحجب سطور الأدلة الأصلية من سجل Actions حتى لا تظهر أسماء اللاعبين أو IPs. لا تضع أسرارًا أو أسماء لاعبين في الملف.

## متغيرات داخلية

- `PYTHONPATH=src` يضبطه Workflow.
- `SELECTED_TOOL` و`SELECTED_PATH` يملؤهما إدخال التشغيل اليدوي.
- `GH_TOKEN` يوفره GitHub مؤقتًا لتنزيل مصدر المستودع؛ لا يُطبع.

## قيود

- المهمة اليدوية لا تقبل إلا أدوات قراءة محددة؛ لا يوجد shell أو RCON حر أو كتابة SFTP.
- `server.read_file` يقبل مسارًا مسموحًا فقط، بحد إخراج 64 KiB، مع تنقيح أنماط الأسرار.
- لا ترفع المهمة ملفات أو artifacts، لكن نتيجة التشغيل تظهر في سجل GitHub Actions؛ لا تختَر ملفات تحوي بيانات حساسة غير لازمة.
- وضع `ai.ask` يستخدم Gemini Function Calling، لكن الوظائف المعلنة تتضمن القراءة فقط وتُمرّر عبر `ReadOnlyToolRouter` و`SafetyGate`. لا توجد دوال كتابة أو shell.
- أداة `server.players` تعيد عدد اللاعبين فقط وتحجب الأسماء لأن سجل Actions في هذا المستودع ليس قناة خاصة.
- خادم MCServerHost المجاني قد ينام بعد خلوه من اللاعبين؛ RCON لا يوقظه. شغّل السيرفر قبل طلب فحص حي.