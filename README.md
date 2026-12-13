# Free Configs

جمع‌آوری خودکار کانفیگ‌های رایگان + تست واقعی (با xray) + تفکیک بر اساس اپراتور.

## فایل‌های خروجی (پوشه `output/`)

| فایل | معنی |
|---|---|
| `all.txt` | همه کانفیگ‌هایی که روی GitHub تست موفق داشتن |
| `universal.txt` | کانفیگ‌هایی که روی هر ۴ اپراتور سبزن |
| `mci.txt` / `irancell.txt` / `tci.txt` / `rightel.txt` | فقط سبزها برای همراه اول / ایرانسل / مخابرات / رایتل |
| `by_type/*.txt` | دسته‌بندی بر اساس نوع: reality, cdn-ws, grpc, trojan, ss |
| `*_b64.txt` | همون فایل‌ها به صورت base64 (برای لینک اشتراک توی کلاینت) |
| `report.json` | آمار و جزئیات |

نام هر کانفیگ مثل این شروع می‌شه: `[MCI✅ IRC❌ TCI✅ RTL➖] reality | vless-tcp-reality`

- ✅ روی اون اپراتور تست موفق
- ❌ تست ناموفق
- ➖ هنوز تست نشده یا نتیجه قدیمی (بیشتر از ۳ روز)

لینک اشتراک (جایگزین USER و REPO کن):
`https://raw.githubusercontent.com/USER/REPO/main/output/mci_b64.txt`

## کاربرد هر نوع

- **reality**: پایدارتر و ضدفیلتر، برای استفاده روزمره
- **cdn-ws**: وب‌گردی از پشت CDN، معمولا وقتی IP مستقیم بلاک شده
- **grpc**: اتصال طولانی و تماس
- **trojan / ss**: سبک‌تر، بعضی اپراتورها بهتر جواب می‌دن

کاربرد واقعی رو نتیجه تست اپراتور مشخص می‌کنه، نه این دسته‌بندی.

## چرا تست اپراتورها جداست؟

GitHub Actions سرورش خارج ایرانه؛ پس فقط می‌تونه بگه کانفیگ «زنده» هست یا نه، نه اینکه روی همراه اول یا ایرانسل کار می‌کنه.
برای ✅/❌ هر اپراتور باید روی همون اینترنت تست کنی و نتیجه رو push کنی.

### تست محلی (روی اینترنت همون اپراتور، VPN خاموش)

نیازها: Python 3، curl، و xray (فایل xray رو از صفحه releases پروژه Xray-core بگیر).

```bash
git pull
python freeconfigs.py local --operator mci        # روی سیم‌کارت/نت همراه اول
python freeconfigs.py local --operator irancell   # روی نت ایرانسل
python freeconfigs.py local --operator tci        # روی نت مخابرات
python freeconfigs.py local --operator rightel    # روی نت رایتل
git add operators && git commit -m "test results" && git push
```

با push شدن `operators/*.json`، workflow خودش دوباره اجرا می‌شه و فایل‌های خروجی با برچسب جدید ساخته می‌شن.
روی گوشی اندروید با Termux هم می‌شه همین کارها رو کرد.

## هشدار امنیتی

کانفیگ‌های رایگان عمومی ممکنه ترافیک شما رو ببینن یا دستکاری کنن. برای بانک، ایمیل و حساب‌های مهم ازشون استفاده نکنید.
