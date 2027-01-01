# StarsBoxPvp — خارطة الطريق وحالة الجاهزية

آخر تدقيق موثق: 1 يناير 2027. المستودع: `alsobr48-sketch/StarsBoxPvp-Control2`، الفرع `main`.

القاعدة الحاكمة: القراءة الحية مفعّلة عبر قائمة RCON ثابتة فقط. لا تغييرات ملفات أو إعدادات أو عالم السيرفر، ولا أوامر إدارية أو APPLY.

## الحالة المؤكدة

| القدرة | الحالة |
|---|---|
| RCON الحي من GitHub Actions | **نجح**؛ ChatGPT شغّل `server.diagnostics` مباشرة دون Gemini وأعاد استجابة حقيقية من السيرفر |
| عدد اللاعبين | لاعب واحد وقت الفحص؛ الأسماء لا تُعاد أو تُحفظ |
| TPS | 20.0 / 20.0 / 20.0 لفترات 1 و5 و15 دقيقة |
| إصدار السيرفر | Paper 1.21.11-133 / Minecraft 1.21.11؛ تمت معالجة رد Paper المؤقت بإعادة محاولة محدودة |
| الإضافات | 14 إضافة محمّلة |
| Gemini Function Calling | **نجح حيًا** على `gemini-3.8-flash` واستدعى `diagnose_server` |
| تشغيل ChatGPT عبر GitHub | **نجح**؛ يوجد مسار مباشر `RCON_DIAGNOSTICS_DIRECT` ينفذ `server.diagnostics` دون اعتماد على Gemini |
| SFTP إلى MCServerHost | **لم يتصل**؛ محاولة [run #53184949477](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53184949477) أثبتت أن حقول SFTP الخمسة فارغة، فرفض الفحص المسبق قبل SSH. أضيف مسار مباشر وآمن، وينتظر الإعدادات |
| النسخ الاحتياطي/إدارة الإضافات/الإعدادات | أدوات محلية واختبارات؛ لا تُنفّذ على السيرفر |
| الكتابة وAPPLY والأوامر الإدارية | **مقفلة**؛ لا يوجد مسار إنتاجي للكتابة |

## تشغيلات مرجعية

- آخر تشخيص RCON مباشر من ChatGPT (دون Gemini): [Actions run #53182768810](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53182768810)
- CI بعد إضافة فحص SFTP المباشر وحجب أدلة السجل: **176 اختبارًا ناجحًا**، وتجميع Python وتوافق الاعتماديات وYAML ومسح الأسرار كلها ناجحة: [run #53185188703](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53185188703).

## الملفات والتعديلات

- `.github/workflows/readonly-server-manual.yml`: تشغيل يدوي أو طلب ChatGPT مخصص؛ وضع `RCON_DIAGNOSTICS_DIRECT` يشغّل RCON مباشرة ولا يعتمد على Gemini.
- `src/starsboxpvp/tool_orchestrator.py`: قائمة الأدوات الثابتة، ومنها التشخيص المجمّع.
- `src/starsboxpvp/gemini_tools.py`: Gemini Function Calling، مع إعادة محاولة محدودة للضغط وإرجاع نتائج التشخيص دون طلب تلخيص ثانٍ.
- `src/starsboxpvp/rcon_client.py`: Source RCON بأوامر `list/tps/version/plugins` فقط، مع إغلاق stream/socket عند كل مسار فشل.
- `src/starsboxpvp/sftp_paramiko.py`: تحقق SSH ببصمة موثوقة؛ لا نعد SFTP حيًا قبل اختبار مستقل.

## ما بقي

1. اختبار SFTP الحي فقط بعد توفر بصمة SSH موثوقة وبيانات الدخول المطلوبة.
2. إضافة تقرير تشخيص ملفات `latest.log` بعد نجاح SFTP.
3. تصميم النسخ الاحتياطي/الاستعادة على السيرفر كمرحلة منفصلة، مع تحقق واسترجاع تجريبي.
4. لا يُفتح أي تعديل إنتاجي أو APPLY قبل مراجعة منفصلة وموافقة صريحة.

الخطة المجانية في MCServerHost قد تُدخل السيرفر في وضع النوم عند عدم وجود لاعبين؛ RCON لا يوقظه. ولا يعني فحص واحد ناجح أن الخدمة ستظل متاحة دائمًا.
