# StarsBoxPvp — خارطة الطريق وحالة الجاهزية

آخر تحقق حي: 1 يناير 2027. المستودع: `alsobr48-sketch/StarsBoxPvp-Control2`، الفرع `main`.

## الحالة المؤكدة

| المجال | الحالة |
|---|---|
| RCON | ناجح عبر GitHub Actions؛ قائمة قراءة ثابتة، وعدد اللاعبين فقط دون أسماء، وTPS وإصدار Paper والإضافات |
| SFTP | ناجح ببصمة SSH مثبتة؛ تمت قراءة `logs/latest.log` وجرد ملفات JAR |
| Paper | Paper 1.21.11-133 / Minecraft 1.21.11 |
| الأداء | آخر تقرير أعاد TPS ‏20.0 خلال 1 و5 و15 دقيقة |
| سجل الإنتاج | فحص 322 سطرًا: 299 INFO و22 WARN وسطر UNKNOWN واحد؛ ظهر تحذير Java واحد قابل للتصنيف خارج نطاق Bedrock عند السطر 205 |
| تحذير Java | سياق السطر يذكر ViaVersion، لكن لا يوجد Exception أو Event Class أو Stack Frame؛ لا يوجد إسناد سببي مؤكد |
| الإضافات | 14 ملف JAR إجمالًا؛ التقرير الحالي يعرض 12 إضافة خارج نطاق Bedrock وإصداراتها حيث أمكن استخراجها |
| التقرير الموحد | `server.full_diagnostics` يجمع RCON وSFTP في أداة واحدة، ويستبعد نتائج Bedrock من تقرير المشكلات |
| النسخ المشفّر الثابت لـPlugins | المحرك والـWorkflow اليدوي جاهزان؛ التشغيل ينتظر `STARSBOX_BACKUP_ENCRYPTION_KEY` |
| التعديل الإنتاجي | SFTP Writer معطل وAPPLY مقفل؛ لا أوامر إدارية أو shell |

## تشغيلات التحقق

- التقرير الموحد الحي: [run #53193296014](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53193296014).
- فحص سجل الإنتاج عبر SFTP: [run #53192460914](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53192460914).
- إسناد تحذير Java وجرد الإضافات: [run #53192612404](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53192612404).
- CI: [202 اختبارًا ناجحًا، YAML ناجح، ومسح أسرار ناجح — run #53193484658](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/runs/53193484658).

## ما بقي

1. إضافة Secret باسم `STARSBOX_BACKUP_ENCRYPTION_KEY` ثم تشغيل [Workflow النسخ المشفّر](https://github.com/alsobr48-sketch/StarsBoxPvp-Control2/actions/workflows/encrypted-plugin-backup.yml) يدويًا.
2. تنزيل Artifact المشفّر وحفظه مع المفتاح؛ وفكّه/التحقق محليًا قبل الاعتماد عليه.
3. بناء لقطة متسقة للعالم وقواعد البيانات عبر لوحة الاستضافة ونافذة صيانة، ثم اختبار استعادة منفصلة.
4. بعد إثبات الاستعادة فقط، مراجعة تطبيق تغييرات ملف واحد مع موافقة يدوية وخطة تراجع.
لا توجد أي كتابة أو تعديل أو حذف على MCServerHost حتى الآن. نجاح الاتصال لا يعني تفعيل SFTP Writer أو صلاحيات APPLY.