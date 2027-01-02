# StarsAgent — اقتراحات إدارة السيرفر

## الحالة

أضيفت الطبقة الأولى من إدارة السيرفر إلى Gemini Function Calling. يستطيع الوكيل تحويل طلب إداري إلى اقتراح أمر مضبوط ومراجعته قبل التنفيذ.

**هذه الطبقة لا تنفّذ أوامر RCON ولا تكتب عبر SFTP.** عميل RCON الحالي ما زال قراءة فقط، و`SftpWriter` ما زال مقفلاً، و`APPLY` غير مفتوح. لا يغيّر إرسال طلب إلى Gemini حالة السيرفر.

## الأوامر التي يمكن اقتراحها

| الإجراء | صيغة الأمر التي تُعرض للمراجعة |
|---|---|
| `broadcast` | `say <message>` |
| `set_difficulty` | `difficulty peaceful/easy/normal/hard` |
| `set_weather` | `weather clear/rain/thunder` |
| `set_time` | `time set day/noon/night/midnight` |
| `set_gamerule` | `gamerule <allowlisted-rule> true/false` |
| `whitelist_add` | `whitelist add <Java-username>` |
| `whitelist_remove` | `whitelist remove <Java-username>` |

الأفعال خارج هذه القائمة مرفوضة. لا يوجد أمر نصي عام، ولا shell، ولا `stop` أو `restart` أو `reload` أو `ban` أو `kick` أو `op` أو `deop`.

## دورة الاقتراح

1. يطلب المشغّل من Gemini اقتراح تغيير محدد.
2. يستدعي Gemini الدالة `propose_server_action` بمدخلات منظمة.
3. يتحقق `action_proposals.py` من اسم الإجراء والحقول والقيم. النصوص الحرة محدودة، وتُرفض فواصل الأوامر ومحارف التحكم.
4. يُنشأ رقم اقتراح `SAP-...` ومعاينة الأمر ووقت انتهاء بعد 30 دقيقة.
5. تُحسب بصمة SHA-256 تربط الإجراء والوسائط والأمر المعروض والوقت ورقم الاقتراح.
6. تُعرض البصمة ومعاينة الأمر للمشغّل. النتيجة تحمل دائمًا `executed=false` و`execution_status=not_executed`.

تتحقق `verify_proposal_approval` من أن البصمة التي أدخلها المشغّل تطابق الاقتراح نفسه، وأن الاقتراح لم ينتهِ أو يتغير. **هذا التحقق وحده لا يرسل أمرًا ولا يمنح صلاحية تنفيذ.**

## كيفية تجربة الاقتراح

افتح [StarsBoxPvp — Manual read-only server tools](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/workflows/readonly-server-manual.yml)، ثم:

1. اختر `ai.ask`.
2. اكتب طلبًا محددًا، مثل: `اقترح تغيير الطقس إلى clear`.
3. شغّل الـWorkflow واقرأ معاينة الأمر ومعرّف الاقتراح وبصمة الموافقة في النتيجة.

تحتاج هذه التجربة إلى Secret `GEMINI_API_KEY` كما في دليل الإعداد الموجود. لا تحتاج إلى فتح RCON أو SFTP لتنفيذ عملية الاقتراح نفسها.

## ما لم يُبنَ بعد

- لا توجد مرحلة تنفيذ موافق عليها لتمرير أمر RCON إلى الخادم.
- لا يوجد حاليًا مخزن دائم للاقتراحات بين تشغيلات GitHub Actions؛ احتفظ بنص الاقتراح كاملًا عند مراجعته.
- لا توجد كتابة SFTP أو استبدال إعدادات أو رفع JAR أو إعادة تشغيل.
- لم يُفتح `APPLY` ولم يحدث أي اتصال كتابة بالإنتاج.

المرحلة التالية هي ربط موافقة بشرية مستقلة باقتراح واحد محدد، ثم بناء منفذ RCON/SFTP منفصل بعمليات محدودة واختبارات rollback وفحوص ما بعد التنفيذ. لا يجوز جعل ناتج Gemini وحده موافقة أو تنفيذًا.
