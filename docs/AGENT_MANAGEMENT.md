# StarsAgent — اقتراح وتنفيذ إجراءات RCON بموافقة يدوية

## الحالة الحالية

أصبح لدى StarsAgent مساران منفصلان:

1. **Gemini Function Calling:** يقرأ حالة السيرفر ويقترح إجراءً من قائمة typed محددة.
2. **منفذ RCON المعتمد:** Workflow يدوي مستقل ينفّذ اقتراحًا واحدًا فقط بعد إدخال JSON الاقتراح وبصمته ورمز الموافقة، ثم تأكيد مربع `confirm_apply`.

تم بناء المنفذ واختباره آليًا في فرع التطوير؛ لا يعني ذلك أن أي أمر إداري نُفّذ على سيرفر الإنتاج. لم نشغّل Workflow التنفيذ ولم نرسل أمرًا إداريًا إلى MCServerHost.

## الأوامر المسموحة

| الإجراء | الأمر الذي يعاد بناؤه داخليًا |
|---|---|
| `broadcast` | `say <message>` |
| `set_difficulty` | `difficulty peaceful/easy/normal/hard` |
| `set_weather` | `weather clear/rain/thunder` |
| `set_time` | `time set day/noon/night/midnight` |
| `set_gamerule` | `gamerule <allowlisted-rule> true/false` |
| `whitelist_add` | `whitelist add <Java-username>` |
| `whitelist_remove` | `whitelist remove <Java-username>` |

قواعد gamerule المقبولة محددة داخل `action_proposals.py`. لا يوجد حقل نصي لأمر RCON عام. تُرفض الأفعال غير المدرجة، بما فيها `stop`, `restart`, `reload`, `ban`, `kick`, `op`, `deop`.

## الخطوة الأولى: اطلب اقتراحًا من Gemini

افتح [StarsBoxPvp — Manual read-only server tools](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/workflows/readonly-server-manual.yml):

1. اختر `ai.ask`.
2. اكتب طلبًا واضحًا، مثل: `اقترح تغيير الطقس إلى clear`.
3. شغّل الـWorkflow.
4. من نتيجة `propose_server_action` انسخ كائن `proposals[0]` كاملًا، واحتفظ بالقيمتين `approval_digest` و`approval_id`.

يُنشئ الاقتراح معرّفًا `SAP-...`، وبصمة SHA-256 تربط الإجراء والوسائط ومعاينة الأمر والوقت، وصلاحية قدرها 30 دقيقة. يعرض أيضًا رمز موافقة مختصرًا `APR-...` مشتقًا من أول 12 حرفًا من البصمة.

## الخطوة الثانية: راجع ثم نفّذ يدويًا

افتح [StarsBoxPvp — Manually approved RCON action](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/workflows/approved-rcon-action.yml)، ثم أدخل:

- `proposal_json`: كائن `proposals[0]` كاملًا دون تعديل.
- `approval_digest`: بصمة SHA-256 الكاملة من الاقتراح.
- `reviewed_command`: أعد كتابة نص `command_preview` كما ظهر تمامًا.
- `approval_id`: رمز `APR-...` الظاهر في النتيجة.
- `confirm_apply`: اختر `true` فقط بعد مراجعة الأمر الذي سيصدر من الاقتراح.

لا تشغّل الـWorkflow قبل التأكد من الإجراء والوسائط والقيمة. يجب أن يطابق `reviewed_command` معاينة الاقتراح حرفيًا. الـWorkflow يعمل من فرع `main` فقط. عند ترك التأكيد `false` لا ينفذ أي أمر، ولا تُمرر كلمة مرور RCON إلى خطوة التنفيذ.

### ما الذي يتحقق منه المنفذ؟

قبل فتح اتصال RCON، يقوم `approved_rcon_executor.py` بالآتي:

1. يرفض أي JSON بحقول ناقصة أو زائدة، أو معرّف اقتراح غير صالح.
2. يتحقق من البصمة الكاملة وتاريخ الصلاحية.
3. يتحقق من رمز الموافقة المختصر.
4. يعيد إنشاء الأمر من قائمة الأفعال typed، ثم يقارنه حرفيًا بمعاينة الأمر المرسلة.
5. يمرر الإجراء إلى `SafetyGate` في مستوى APPLY مع مسار RCON محدد وموافقة مطابقة.
6. يفتح اتصال RCON ويرسل أمرًا واحدًا فقط، ثم يغلق الاتصال.

لا تُقبل أوامر RCON حرة ولا تمرر مخرجات Gemini كنص أوامر مباشر. عميل RCON العام يظل يقبل أوامر القراءة الأربعة فقط؛ مسار التنفيذ الداخلي خاص بالمنفذ المعتمد.

## ما الذي يظهر بعد التنفيذ؟

لا يطبع الـWorkflow نص استجابة RCON الخام، حتى لا يظهر نص رسالة البث أو اسم لاعب في السجل. يعيد ملخصًا يتضمن نجاح الإرسال، ونوع الإجراء، وبصمة SHA-256 للاستجابة مع حجب محتواها.

**وصول رد RCON لا يثبت وحده أن حالة السيرفر أصبحت كما قصدنا.** بعد نتيجة التنفيذ شغّل فحصًا منفصلًا من أدوات القراءة للتحقق من الحالة الناتجة.

## حدود وملاحظات الموافقة

- SHA-256 هنا يربط بيانات الاقتراح ببعضها ويكشف تعديلها؛ **ليس توقيعًا رقميًا ولا إثبات هوية**. موافقتك الصريحة هي تشغيل Workflow يدويًا بعد مراجعة الحقول وتأكيد `confirm_apply`.
- الاقتراح صالح 30 دقيقة؛ المنفذ يعيد التحقق من الوقت ولا يقبل الاقتراح المنتهي أو المعدّل.
- لا يوجد تشغيل تلقائي من Gemini؛ استدعاء `propose_server_action` لا يفتح اتصال RCON.
- لا يوجد SFTP write أو استبدال إعدادات أو رفع JAR أو إعادة تشغيل.
- `APPLY` لا يُفتح عبر متغيرات البيئة. الفتح البرمجي المحصور يوجد داخل CLI الخاص بالـWorkflow اليدوي وبعد التحقق من المدخلات.

## اقتراح تعديل إعداد عبر SFTP — دون تطبيق

أصبح Gemini قادرًا على إعداد اقتراح تعديل واحد في ملف إعداد YAML لإضافة Java، لكن هذه الوظيفة **proposal-only** ولا تكتب إلى السيرفر.

1. افتح [StarsBoxPvp — Manual read-only server tools](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/workflows/readonly-server-manual.yml).
2. اختر `ai.ask`.
3. اطلب تعديلًا واحدًا محددًا، مثل: «اقترح تغيير `combat.cooldown` في `plugins/StarsBoxPvp/config.yml` إلى 6».
4. راجع معاينة diff، وقارن بصمتي الملف الحالي والمقترح، واحتفظ بمعرّف الاقتراح وبصمة الموافقة.

### النطاق والقيود

- المسارات المقبولة حاليًا: `plugins/<Plugin>/config.yml`, `config.yaml`, `settings.yml`, أو `settings.yaml`.
- يُسمح بتعديل قيمة scalar واحدة موجودة مسبقًا، مع الحفاظ على نوعها (نص/Boolean/عدد).
- تُرفض مفاتيح كلمات المرور والأسرار وTokens وAPI keys وAuth وRCON وقواعد البيانات وWebhooks.
- تُستبعد إعدادات Geyser وFloodgate وملفات JAR وكل المسارات الأخرى.
- الاقتراح مرتبط بـ SHA-256 للملف قبل التعديل وبعده، وبصمة موافقة كاملة ورمز `APR-...`، وصلاحيته 30 دقيقة.
- SHA-256 هنا checksum لربط الحقول وكشف التعديل عند مقارنته بالاقتراح الأصلي؛ ليس توقيعًا رقميًا ولا إثبات هوية. يجب مراجعة diff والمسار والقيمة ومطابقة البصمة يدويًا.
- يعرض Gemini الـdiff بعد تنقيح الأنماط السرية. قد يعيد PyYAML تنسيق الملف أو إزالة التعليقات؛ لذلك يجب مراجعة كامل معاينة التغيير قبل أي تطبيق.

**لا يوجد تطبيق SFTP في هذه المرحلة.** لم يتم تفعيل `SftpWriter`، ولا يزال `ParamikoSftpTransport.write_bytes` يرفض الكتابة. لا يرفع هذا الاقتراح أي ملف، ولا يغير أي ملف إنتاج، ولا ينشئ Snapshot أو نسخة احتياطية.
