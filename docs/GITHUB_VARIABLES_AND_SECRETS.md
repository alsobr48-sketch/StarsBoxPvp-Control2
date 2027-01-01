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

تُقرأ هذه القيم فقط بواسطة `readonly-server-manual.yml` عند اختيار الأداة المقابلة. لا تستخدمها CI أو مهام TCP.

| الاسم | الاستخدام |
|---|---|
| `MC_SFTP_PASSWORD` | كلمة مرور حساب SFTP لأدوات `server.latest_log_diagnostics` و`server.plugin_files` و`server.read_file` و`server.bedrock_java_diagnostics` و`server.java_warning_diagnostics` |
| `MC_RCON_PASSWORD` | كلمة مرور RCON لأدوات `server.players` و`server.tps` و`server.version` و`server.plugins` و`server.diagnostics` وكذلك Gemini Function Calling |
| `GEMINI_API_KEY` | مفتاح Google AI Studio لوضع `ai.ask` وطلب التشخيص الذي يطلقه ChatGPT؛ يحوّله Workflow إلى ملف مؤقت داخل Runner |

أضفها من Settings ← Secrets and variables ← Actions ← Secrets. لا تضعها في Variables أو ملفات المستودع أو المحادثة. لا تُنشأ قيمة السر تلقائيًا؛ عند تشغيل `ai.ask` ينشئ Workflow ملفًا مؤقتًا في `$RUNNER_TEMP/gemini_api_key.txt` بصلاحية `600`، يقرأه البرنامج ثم يحذفه عند انتهاء الخطوة.

## نتيجة فحص SFTP الأخير

نجح الاتصال الحي في [run #53187861573](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53187861573).
استُخرج مفتاح SSH من العنوان والمنفذ المحددين بخوارزمية `ssh-ed25519`، واستُخدمت بصمته
للتحقق من جلسة SFTP التي قرأت `logs/latest.log` بنجاح. طريقة الاكتساب TOFU ولم يؤكدها
MCServerHost من قناة مستقلة بعد. البصمة الحالية مثبتة في
`config/sftp_host_key_sha256.txt`؛ لا تضف متغيرًا اسمه `MC_SFTP_HOST_KEY_SHA256`.

نتيجة السجل: 245 سطرًا (222 INFO و22 WARN وسطر UNKNOWN واحد). حُجبت أسطر الأدلة
الأصلية من سجل Actions لتجنب كشف أسماء اللاعبين وعناوين IP.

## طريقة تشغيل القراءة الحية

1. أضف Variables الخاصة بالخدمة التي تريد استخدامها فقط.
2. أدوات SFTP تستخدم بصمة SSH المثبتة في `config/sftp_host_key_sha256.txt`؛ لا تُستخرج بصمة جديدة تلقائيًا في كل تشغيل.
3. أضف Secret الخاص بالخدمة المختارة فقط.
4. افتح Actions ← `StarsBoxPvp — Manual read-only server tools` ← Run workflow.
5. اختر أداة واحدة. `server.diagnostics` يجمع عدد اللاعبين فقط وTPS والإصدار والإضافات عبر RCON؛ وتقرأ `server.bedrock_java_diagnostics` إعدادات Geyser/Floodgate دون مفاتيحها، بينما تربط `server.java_warning_diagnostics` تحذيرات Java بأسماء JAR وإصداراتها. استخدم `server.read_file` فقط لمسار نسبي ضمن allowlist.
6. لاختيار `ai.ask`، أضف `GEMINI_API_KEY` وأسرار/Variables خدمة واحدة على الأقل (RCON أو SFTP)، ثم اكتب سؤالك.
7. يوجد push-trigger مخصص عند تحديث `.github/trigger-gemini-readonly.txt`: `RCON_DIAGNOSTICS_DIRECT` لفحص RCON مباشر، و`SFTP_LOG_DIAGNOSTICS_DIRECT` لقراءة latest.log وتشخيصه دون Gemini، و`SFTP_BEDROCK_JAVA_DIAGNOSTICS_DIRECT` لفحص Geyser/Floodgate وإعدادات Java، و`SFTP_JAVA_WARNING_DIAGNOSTICS_DIRECT` لربط تحذيرات Java بإضافات JAR وإصداراتها دون كشف نصوص السجل، و`GEMINI_HEALTH_CHECK` لاختبار Gemini دون السيرفر؛ وأي نص آخر يرسل كسؤال قراءة فقط إلى Gemini. تقارير SFTP تحجب سطور الأدلة الأصلية حتى لا تظهر أسماء اللاعبين أو IPs. لا تضع أسرارًا أو أسماء لاعبين في الملف.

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