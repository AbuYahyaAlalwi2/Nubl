# تشغيل Nubl Console محلياً

## المتطلبات

- Docker Desktop يعمل بمحرك Linux.
- توزيعة Ubuntu في WSL2 (وجودها ليس مطلوباً لتشغيل أوامر Docker من PowerShell).
- المستودعان في المسارين الافتراضيين:
  - `C:\Users\DELL\Downloads\open-asm-audit`
  - `C:\Users\DELL\Downloads\Nubl`

## تشغيل الخدمات

افتح PowerShell ونفّذ:

```powershell
Set-Location 'C:\Users\DELL\Downloads\open-asm-audit'
$docker = 'C:\Users\DELL\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe'
& $docker compose -f .\docker-compose.yml -f .\docker-compose.nubl.yml up -d --build console core-api postgres redis rustfs geo-ip migration
```

افتح الواجهة على `http://127.0.0.1:3000`. عند أول تشغيل، أنشئ حساب المالك
وسجّل الدخول بالطريقة المعتادة. يفتح تطبيق Windows الواجهة نفسها داخل نافذته
ويحفظ جلستها في ملف تعريف متصفح محلي دائم. تبقى مصادقة API مفعّلة ولا تُنشر
المنافذ إلا على `127.0.0.1`.

تُربط منافذ الخدمات المنشورة على `127.0.0.1` فقط. تُحفظ كلمات المرور والمفاتيح العشوائية في ملفات `.env` مستثناة من Git. لا تشارك هذه الملفات أو ترفعها.

## تشغيل تطبيق Nubl على Windows

شغّل تطبيق Nubl؛ يفتح واجهة OpenASM المحلية. بعد تسجيل الدخول، اختر
**Nubl local workspace** من القائمة. تبقى بيانات Nubl في SQLite المحلية؛
وتبقى بيانات OpenASM في PostgreSQL المحلي التابع لخدمات Docker.

## إيقاف الخدمات

```powershell
Set-Location 'C:\Users\DELL\Downloads\open-asm-audit'
$docker = 'C:\Users\DELL\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe'
& $docker compose -f .\docker-compose.yml -f .\docker-compose.nubl.yml stop console core-api postgres redis rustfs geo-ip
```

لا تستخدم `down -v`؛ فهذا يحذف وحدات التخزين الدائمة.

## حدود التشغيل الحالي

- لا يبدأ أمر التشغيل `oasm-worker` ولا أي موصل أو فحص شبكي.
- لا تُرحّل قاعدة SQLite إلى PostgreSQL ولا تُحذف؛ تبقى واجهة Nubl المحلية متاحة من التطبيق.
- يجب مراجعة ربط الصلاحيات والسياسات والموافقات مع العمال قبل تفعيل الفحوص أو تنفيذها.
