# StarsBoxPvp — نظام SFTP الآمن

## الحالة الحالية

نجح أول اتصال SFTP حي في [GitHub Actions run #53187861573](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53187861573).
استُخرج مفتاح الخادم العام من `15.204.197.180:2022` عبر TOFU، بخوارزمية `ssh-ed25519`،
ثم استُخدمت بصمته للتحقق من الاتصال الثاني قبل المصادقة وقراءة `logs/latest.log`.
هذه بصمة TOFU رصدها GitHub Runner وليست مصادقة مستقلة من MCServerHost؛ ينبغي مقارنتها مع دعم المزود عند توفر تأكيد رسمي.

نتيجة القراءة الحية: 245 سطرًا، منها 222 INFO و22 WARN وسطر UNKNOWN واحد.
لم تُعرض أسطر السجل الأصلية؛ حُجبت الأدلة النصية لتجنب كشف أسماء اللاعبين أو عناوين IP.

آخر تحقق مباشر من Geyser/Floodgate في [run #53191860548](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53191860548):
- Geyser `java.auth-type=floodgate` ومنفذ Bedrock `10020/UDP`.
- سجل Geyser/Floodgate: 22 INFO و2 WARN و0 ERROR.
- ملف المفتاح المحدد في Floodgate موجود كملف عادي، وحجمه الظاهر عبر SFTP stat هو 16 بايت.
  هذا فحص metadata فقط؛ لم تُقرأ محتويات الملف، ولذلك لم يتم التحقق من أنه مفتاح PEM صالح.
- لم يُثبت السجل استثناء Java محدداً أو Stack Trace. يوجد تحذير واحد في سياق ViaVersion عند السطر 205، لكن ذلك لا يثبت أن ViaVersion هو السبب.

فحص RCON في [run #53190649519](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2):
Paper `1.21.11-133`، TPS `20.0` في قياسات الدقيقة و5 و15 دقيقة، ولا يعرض التقرير أسماء اللاعبين.

فحوصات CI على [run #53191860391](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53191860391)
نجحت مع 197 اختباراً وفحص YAML وفحص الأسرار.
البصمة الحالية محفوظة في `config/sftp_host_key_sha256.txt` ويستخدمها الـWorkflow كمرجع ثابت في الاتصالات اللاحقة.
إذا غيّر المزود مفتاح SSH، سيرفض الاتصال حتى تُراجع البصمة وتُحدّث يدويًا.

## تشغيل فحص SFTP المباشر من ChatGPT

تحتاج Variables التالية: `MC_SFTP_HOST`, `MC_SFTP_PORT`, `MC_SFTP_USERNAME`،
وSecret واحد هو `MC_SFTP_PASSWORD`. تُحمّل بصمة المضيف المثبتة من
`config/sftp_host_key_sha256.txt` داخل المستودع، ولا يلزم متغير GitHub باسم
`MC_SFTP_HOST_KEY_SHA256`.

عند وجود `SFTP_LOG_DIAGNOSTICS_DIRECT` في أول سطر من
`.github/trigger-gemini-readonly.txt`، يقرأ GitHub Actions ملف
`logs/latest.log` فقط، ويعيد التصنيفات والأعداد دون أسطر السجل الأصلية.
هذا المسار لا يستدعي Gemini ولا يفتح أي صلاحية كتابة.

## فحص Geyser/Floodgate وتحذيرات Java

الأداة `server.bedrock_java_diagnostics` تقرأ إعدادات Geyser وFloodgate و`logs/latest.log`
مع إرجاع metadata فقط؛ لا تقرأ محتوى ملفات المفاتيح.
الأداة `server.java_warning_diagnostics` تقارن تحذيرات Java مع أسماء ملفات JAR المثبتة،
وتعيد إطارات Java وأسماء الأنواع/الدوال وإصدارات الإضافات المستخرجة من أسماء JAR أو
رموز إصدار صريحة في سجل الإقلاع. لا تعيد رسائل السجل الأصلية.

نتيجة القراءة الحية بتاريخ 2027-01-01:
- Geyser `java.auth-type=floodgate`، وFloodgate يحدد ملف مفتاح في إعداداته.
  منفذ Bedrock المضبوط هو `10020`. لم تُقرأ ملفات المفاتيح ولم تُقارن محتوياتها.
- رسائل Geyser/Floodgate في السجل: 22 INFO و2 WARN و0 ERROR.
- تحذير Java واحد عند السطر 205، ظهر ضمن سياق ViaVersion. لم يُكتشف نوع استثناء
  محدد أو Stack Trace أو Event class؛ لذلك لا يمكن الجزم أن ViaVersion هو السبب.
- جرد 14 إضافة. الإصدارات المستخرجة تشمل ViaVersion 5.13.2 وViaBackwards 5.13.2
  وGeyser 2.13.0-SNAPSHOT. إصدار Floodgate لم يظهر في اسم JAR أو سجل الإقلاع المقروء.

فحص RCON الحي في [run #53190649519](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53190649519)
أظهر Paper 1.21.11-133 وTPS 20.0 في قياسات 1 و5 و15 دقيقة، ولا يعرض أسماء اللاعبين.
لم تُجر أي تغييرات على ملفات السيرفر.

التوافق المرجعي: إصدار ViaVersion 5.13.2 يدعم Paper ويعلن التوافق مع Minecraft Java
1.21.x، كما يدعم عملاء 26.4.1؛ وتذكر وثائق Geyser أن تشغيل Geyser-Spigot ممكن على
Paper 1.20.5 فما فوق مع Java 21 أو أحدث، وأن ViaVersion يمكّن خادم Java الأقدم من قبول
نسخة Java التي يحاكيها Geyser. لذلك لا تثبت البيانات الحالية وجود تعارض إصدار.
راجع [ViaVersion 5.13.2](https://github.com/ViaVersion/ViaVersion/releases) و
[إصدارات Geyser المدعومة](https://geysermc.org/wiki/geyser/supported-versions/).

## الفصل بين القراءة والكتابة

- `SftpReader` (`src/starsboxpvp/sftp_client.py`): الوحيد المفعّل — `read_file/read_text`,
  `read_latest_log`, `list_directory`, `list_plugin_jars`, `stat`.
- `SftpWriter`: موجود هيكليًا لكنه **يرفض دائمًا** في هذا البناء (`SERVER_WRITES_ENABLED=False`)،
  حتى لو مرّر له بوابة APPLY مفتوحة في الكود بكل الضوابط؛ أي محاولة كتابة على خادم تُرفض برسالة صريحة.
- `ParamikoSftpTransport.write_bytes` يرفض أيضًا مباشرة (واجهة مكتملة شكليًا فقط).


## اقتراح تعديلات إعدادات الإضافات عبر Gemini

يوفر `server.propose_config_edit` اقتراحًا واحدًا لتعديل scalar موجود في YAML دون تطبيقه:
- المسار محصور في `plugins/<Plugin>/config.yml` أو `settings.yml` والامتدادات المقابلة `.yaml`.
- يجب أن يكون المفتاح موجودًا، وأن تبقى القيمة الجديدة من النوع نفسه (نص أو Boolean أو عدد).
- تُرفض مفاتيح الأسرار/كلمات المرور/Token/API key/Auth/RCON/Database/Webhook، كما تُستبعد مجلدات Geyser وFloodgate.
- الاقتراح يحتوي SHA-256 للملف الأصلي والمحتوى المقترح، وdiff منقحًا، ومعرّفًا وبصمة موافقة وصلاحية 30 دقيقة.
- بصمة SHA-256 ليست توقيعًا رقميًا ولا إثبات هوية؛ إنها تربط الحقول وتكشف التعديل فقط عند مقارنتها بالاقتراح الأصلي الذي راجعه المشغّل.
- يتم تحليل YAML عبر SafeLoader مع رفض المفاتيح المكررة والبنية المتكررة والقيم غير المدعومة.

**هذه وظيفة STAGE/اقتراح فقط.** `SftpWriter.SERVER_WRITES_ENABLED` ما زال `False`، و`ParamikoSftpTransport.write_bytes` يرفض الكتابة. لا يوجد Workflow تطبيق SFTP؛ لا يحدث تعديل أو رفع أو حذف أو إعادة تشغيل على الإنتاج. كما أن إعادة تسلسل YAML بواسطة PyYAML قد تغير التنسيق أو تزيل التعليقات؛ يظهر ذلك في الـdiff ويجب مراجعته قبل اعتماد أي تطبيق مستقبلي.

## سياسة المسارات المسموحة

كل مسار يمر عبر `path_policy.validate_relative_path` قبل أي حركة على الشبكة:

- يُسمح فقط بنسبي داخل: `logs/` و`plugins/` (بما فيها إعدادات إضافات فرعية)،
  أو ملفات جذرية محددة (`server.properties`, `paper-global.yml`, `paper-world-defaults.yml`,
  `bukkit.yml`, `spigot.yml`, `commands.yml`, `help.yml`, `eula.txt`).
- تُفحص كل مكونات المسار عبر SFTP `lstat` قبل القراءة أو سرد المجلد؛ تُرفض الروابط الرمزية في أي مستوى، ولا يُقبل Transport لا يدعم فحص الروابط.
- يُرفض: المسارات المطلقة، `~`، أحرف القيادة، البايت الفارغ NUL،
  وأي مكوّن `..` — بما في ذلك صيغة ويندوز `..\..\` — حتى لو كان الناتج النهائي داخل الجذر.
- أسماء القوائم القادمة من الخادم تُنظَّف إلى المكوّن الأخير فقط، ونتائج `stat` تُفرض على المسار الموثّق،
  فلا يتسلل مسار خبيث من خادم مخترق/معيب إلى عمليات لاحقة.

## هوية خادم SSH (Host Key Verification)

- يرفض الـ Transport إنشاء اتصال ما لم يُهيأ قبل أي سوكيت ببصمة مثبتة `SHA256:...`
  و/أو ملف `known_hosts`. لا يفعّل الـTransport قبولًا تلقائيًا للمفاتيح.
- بصمة TOFU الحالية رُصدت من GitHub Runner في أول اتصال ثم استُخدمت للتحقق من جلسة SFTP
  التي نجحت في القراءة. لم يؤكدها MCServerHost عبر قناة مستقلة بعد؛ لذلك تظل مخاطرة
  الاعتراض أثناء اكتساب البصمة الأولى قائمة.
- البصمة المثبتة محفوظة في `config/sftp_host_key_sha256.txt` ويجب تحديثها فقط بعد
  التحقق من أي تغيير في مفتاح المضيف مع MCServerHost.
- الوكيل والاكتشاف التلقائي لمفاتيح العميل معطّلان (`allow_agent=False`, `look_for_keys=False`)؛
  الاعتماد يأتي صراحة من كلمة المرور الموجودة في GitHub Secret.

## حدود الحجم وإعادة المحاولة

- حد حجم أي ملف مقروء افتراضيًا 5,000,000 بايت؛ التجاوز يُرفض.
- حد عدد مدخلات أي قائمة 5000.
- إعادة محاولة محدودة (حتى 2 افتراضيًا، حد أقصى 5) مع تراجع أسّي قصير،
  للأخطاء العابرة فقط (Timeout/Connection/OSError) وبجمل خطأ عامة لا تحوي مضيفًا أو مسارًا أو سرًّا.
- الأخطاء الأمنية (بصمة خاطئة، مسار مرفوض) لا تُعاد محاولتها.
- إذا نجح SSH login وفشل فتح قناة SFTP، يُغلق SSHClient فورًا ولا تُحتفظ جلسة يتيمة.

## وظائف القراءة الجاهزة للتشغيل اليدوي

- `read_latest_log()` ← `logs/latest.log` ضمن الحد الحجمي (يغذي محرك [التشخيص](TROUBLESHOOTING.md)).
- `read_text("plugins/<Plugin>/config.yml")` لإعدادات الإضافات.
- `read_text("paper-global.yml")` ونظائرها لملفات Paper.
- `list_plugin_jars()` لسرد jars (أسماء وأحجام) لمدير الإضافات.
- تحذير: قراءة `server.properties` تعيد محتوى قد يحوي `rcon.password`؛
  تُعامل دائمًا كبيانات حساسة ولا تدخل في تقارير أو سجلات، ولا تُطبع قيمها أبدًا.

## إعادة المحاولة والسجلات

- لا تُسجَّل الأسرار ولا المضيفون: رسائل `repr` مُقنّعة، والأخطاء عامة.
- كلمة المرور أو المفتاح لا يمرّان إلا بمعامل البناء للـ Transport، ولا توجد طريقة
  لطباعتهما من أي دالة في الطبقة.

## الاختبارات

- قراءة مسموحة وقراءة إعدادات وقائمة jars.
- رفض Traversal بأشكال متعددة (Unix/Windows/مطلق/`~`/NUL) ورفض جذور غير مسموحة.
- حد الحجم وحد القوائم وإعادة المحاولة المحدودة بالأخطاء العامة الخالية من التسريب.
- بصمة SHA256 مطابقة/مختلفة/سيئة الصيغة وتطبيع RSA SHA2.
- خادم Paramiko loopback حقيقي: قراءة وقوائم و`stat` ورفض روابط رمزية فعلية عبر البروتوكول،
  ورفض البصمة الخاطئة وكلمة المرور الخاطئة دون تسريب.
- الكاتب يرفض دائمًا حتى مع بوابة APPLY مفتوحة بكل الضوابط، ولا يكتب أي بايت للـ Transport.
