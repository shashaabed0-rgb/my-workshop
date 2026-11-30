# مركز الدمشقي للصيانة (نسخة GitHub Pages + Supabase)

## 1. تشغيل الموقع على GitHub Pages
1. أنشئ مستودعاً جديداً (Repository) على GitHub.
2. ارفع الملفات الموجودة في هذا المجلد (`index.html` و `manifest.json`).
3. من إعدادات المستودع: **Settings → Pages → Source: Deploy from a branch → main / root**.

## 2. تجهيز جدول المزامنة في Supabase (مرة واحدة فقط)
افتح **SQL Editor** في مشروعك على Supabase ونفّذ الكود التالي:

```sql
create table if not exists dimashqi_sync (
  room_id text primary key,
  data jsonb not null default '{}'::jsonb,
  updated_at bigint not null default 0
);

alter table dimashqi_sync enable row level security;

create policy "Allow public read write"
on dimashqi_sync for all
using (true)
with check (true);
```

## 3. بيانات الدخول الافتراضية
- **المدير:** رمز PIN الافتراضي `1234` (يُنصح بتغييره من الإعدادات).
