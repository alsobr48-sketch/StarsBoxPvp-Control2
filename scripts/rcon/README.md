# scripts/rcon — واجهة تاريخية لعميل RCON

التنفيذ الحالي لعميل RCON الآمن موجود في:

- `src/starsboxpvp/rcon_client.py` — بروتوكول كامل، وقائمة بيضاء `list/tps/version/plugins` بلا وسائط،
  ورفض كل ما عداها قبل أي حركة شبكية.

يُختبَر ضد Mock Server في `tests/test_rcon_client.py`، كما نجح الاتصال الحي بسيرفر MCServerHost عبر
`.github/workflows/readonly-server-manual.yml` في 1 يناير 2027. نجح فحص TPS والتشخيص المجمّع
للاعبين/TPS/الإصدار/الإضافات. لا تتجاوز القائمة البيضاء ولا تُفعّل أوامر كتابة؛ انظر `docs/RCON.md`.
