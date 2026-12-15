# المساهمة في Nubl

## التطوير

```powershell
git clone https://github.com/AbuYahyaAlalwi2/Nubl.git
cd Nubl
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe main.py
```

## قواعد المساهمة

1. أنشئ فرعاً منفصلاً لكل إصلاح أو ميزة.
2. لا ترفع مفاتيح API أو كلمات مرور أو ملفات قاعدة بيانات أو أدلة شخصية.
3. نفّذ الاختبارات ذات الصلة قبل فتح Pull Request.
4. استخدم وصفاً عربياً أو إنجليزية واضحاً يشرح المشكلة والحل والتحقق.
5. لا تضف خطوات فحص نشط إلى نطاق غير مصرح به.

## التحقق

```powershell
.\.venv\Scripts\python.exe -m pytest tests
```
