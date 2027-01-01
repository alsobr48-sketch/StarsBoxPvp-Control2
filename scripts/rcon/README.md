# scripts/rcon — واجهة تاريخية لعميل RCON

التنفيذ الحالي لعميل RCON الآمن موجود في:

- `src/starsboxpvp/rcon_client.py` — بروتوكول كامل، وقائمة بيضاء `list/tps/version/plugins` بلا وسائط،
  ورفض كل ما عداها قبل أي حركة شبكية.

يُختبَر محليًا فقط ضد Mock Server في `tests/test_rcon_client.py`.
لا يوجد أي Workflow يستخدمه حاليًا، ولم يتصل بسيرفر الإنتاج في هذه المهمة.
الاتصال الحي يحتاج مرحلة موافقًا عليها وكلمة مرور من Secrets — انظر docs/RCON.md.
