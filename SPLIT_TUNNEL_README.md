# SoftEther VPN v5 — Split Tunneling (Domain / IP / GeoIP)

نسخه سفارشی‌شده از **SoftEther VPN Client v5 (Windows)** با قابلیت انتخاب ترافیک عبوری/مستثنی از VPN مستقیماً داخل GUI اصلی (`vpncmgr.exe`).

## قابلیت‌ها
- **فرم ساده داخل `vpncmgr`:** از منوی **Tools → Split Tunneling (Bypass)...** یا منوی راست‌کلیک Tray icon.
- **دو حالت مسیریابی:**
  - **Exclude Mode (Bypass VPN):** همه‌چیز از VPN عبور می‌کند؛ فقط Domain / IP / GeoIP لیست‌شده مستقیم می‌رود.
  - **Include Mode (Only VPN):** همه‌چیز مستقیم می‌رود؛ فقط Domain / IP / GeoIP لیست‌شده از VPN عبور می‌کند.
- **پشتیبانی از Domain و Wildcard:** پشتیبانی از `example.com` و `*.example.com` (و همچنین پیشوندهای `domain:` / `full:` و لینک‌های کامل مثل `https://site.com/path`).
- **پروکسی Split-DNS محلی (`127.0.0.1:53`):** دامین‌های استثنا از DNS فیزیکی resolve می‌شوند تا هم مشکل CDN/IP چرخشی حل شود و هم DNS Leak رخ ندهد (به‌همراه حل خودکار دامین‌ها در پس‌زمینه هنگام اتصال).
- **ادغام خودکار رنج‌های IP (CIDR Aggregation):** لیست‌های بزرگ IP/CIDR و GeoIP قبل از افزودن به جدول مسیریابی ویندوز ادغام می‌شوند تا سرعت مسیریابی بالا بماند.
- **پشتیبانی از GeoIP:**
  - دانلود مستقیم فایل CIDR کشورها با یک کلیک (مثلاً `IR, DE, TR, US`) از منبع پیش‌فرض `ipdeny.com` یا هر URL دلخواه دارای `%s`.
  - امکان Import دستی فایل محلی `.zone` / `.txt` / `.cidr`.
- **اعمال زنده (Hot-Reload):** تغییرات پس از **Save & Apply** بدون نیاز به ریستارت سرویس `vpnclient` ظرف ~۲ ثانیه اعمال می‌شوند. *(برای جابه‌جایی بین Exclude و Include یک بار Disconnect / Connect انجام دهید.)*

## مسیر فایل تنظیمات
- فایل تنظیمات: `C:\ProgramData\SoftEtherVPN\split_tunnel.ini`
- فایل‌های GeoIP: `C:\ProgramData\SoftEtherVPN\geoip\<cc>.zone`

## فایل‌های اضافه‌شده / تغییریافته
- `src/Cedar/SplitTunnel.h` — ساختار تنظیمات، ثابت‌ها و API
- `src/Cedar/SplitTunnel.c` — ذخیره/خواندن INI، پارسر IP/CIDR/Domain، ادغام رنج‌ها (Aggregation) و GeoIP loader
- `src/Cedar/SplitTunnelWin32.c` — مدیریت Routeها در ویندوز، پروکسی DNS محلی، دانلودر GeoIP و فرم مودال Win32
- `src/Cedar/VLanWin32.h` و `src/Cedar/VLanWin32.c` — اتصال به چرخه `RouteTrackingStart` / `RouteTrackingMain` / `RouteTrackingStop`
- `src/Cedar/CM.c` — اضافه شدن آیتم منوی `Split Tunneling (Bypass)...`
- `.github/workflows/split-tunnel-windows.yml` — Workflow آماده GitHub Actions برای بیلد خودکار ویندوز x64

## نحوه بیلد با GitHub Actions
1. این ریپو را به یک ریپوی جدید در اکانت GitHub خود push کنید (بر روی شاخه `main` / `master` / `split-tunnel`).
2. در تب **Actions**، workflow با نام **Build Split-Tunnel Client (Windows x64)** به‌صورت خودکار اجرا می‌شود (یا با **Run workflow** دستی اجرا کنید).
3. پس از اتمام بیلد، یکی از دو Artifact زیر را دانلود کنید:
   - `SoftEther-SplitTunnel-Installer-x64` (نصاب کامل ویندوز x64)
   - `SoftEther-SplitTunnel-Binaries-x64` (فایل‌های `vpnclient.exe`, `vpncmgr.exe`, `vpncmd.exe`, `*.se2`)
