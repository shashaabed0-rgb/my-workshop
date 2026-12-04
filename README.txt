حزمة الاختبار - dimashqi-core-v3 (مركز الدمشقي للصيانة)
=======================================================

الملفات المرفقة:
1. database.sql   -> كود إنشاء الجداول والصلاحيات الأربعة (can_send_whatsapp, can_share_report, can_edit, can_delete) في Supabase.
2. index.html     -> التطبيق المحدث (الإصدار v1.0.3) مع شارة الإصدار في نافذة حول التطبيق وكسر الكاش وفحص الصلاحيات المستقلة.
3. sw.js          -> ملف Service Worker باسم كاش dimashqi-pwa-v33.
4. manifest.json  -> ملف تعريف تطبيق الويب (PWA).

خطوات الاختبار السريع:
1. نفّذ محتوى database.sql في SQL Editor داخل Supabase.
2. ضع SUPABASE_URL و SUPABASE_ANON_KEY داخل ملف index.html (السطرين 174 و 175).
3. لاختبار كسر الكاش والـ Service Worker بشكل صحيح، افتح المشروع عبر خادم محلي (مثل Live Server في VS Code) أو ارفعه مباشرة على GitHub Pages.
