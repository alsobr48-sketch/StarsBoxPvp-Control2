# scripts/sftp — واجهة تاريخية لطبقة SFTP

التنفيذ الحالي لطبقة SFTP الآمنة موجود في مكتبة المنتج:

- القراءة والسياسات والكاتب المقفل: `src/starsboxpvp/sftp_client.py`
- نقل Paramiko الحقيقي (تثبيت بصمة المضيف): `src/starsboxpvp/sftp_paramiko.py`
- سياسة المسارات المشتركة: `src/starsboxpvp/path_policy.py`

لا تتصل هذه الطبقة بأي سيرفر من تلقاء نفسها. يوجد مسار SFTP في Workflow القراءة اليدوي،
لكن **لم يُوثّق اتصال حي بـMCServerHost حتى الآن**. الاختبارات الحالية محلية عبر Transport وهمي
وخادم Paramiko على loopback (`tests/test_sftp_paramiko_local_server.py`). يتطلب التشغيل الحي Secret
وبصمة مضيف موثوقة؛ انظر `docs/SFTP.md`.
