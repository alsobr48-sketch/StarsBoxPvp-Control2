# scripts/sftp — واجهة تاريخية لطبقة SFTP

التنفيذ الحالي لطبقة SFTP الآمنة موجود في مكتبة المنتج:

- القراءة والسياسات والكاتب المقفل: `src/starsboxpvp/sftp_client.py`
- نقل Paramiko الحقيقي (تثبيت بصمة المضيف): `src/starsboxpvp/sftp_paramiko.py`
- سياسة المسارات المشتركة: `src/starsboxpvp/path_policy.py`

لا تتصل هذه الطبقة بأي سيرفر من تلقاء نفسها: تُختبر محليًا عبر Transport وهمي
وخادم Paramiko على loopback (`tests/test_sftp_paramiko_local_server.py`).
الاتصال الحي بـ MCServerHost يحتاج مرحلة مصادقة موافقًا عليها وSecrets وبصمة مثبتة — انظر docs/SFTP.md.
