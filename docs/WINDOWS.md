# اجرای بومی و ساخت Q-HybridCrypt روی ویندوز

[صفحهٔ اصلی](../README.md) · [معماری](ARCHITECTURE_FA.md)

## دانلود و آزمون بدون محیط توسعه

۱. از [اجرای موفق شاخهٔ main](https://github.com/mcodersir/Q-HybridCrypt/actions/workflows/ci-and-release.yml?query=branch%3Amain) بستهٔ `q-hybridcrypt-windows-x86_64` را از بخش **Artifacts** دانلود کن. برای دریافت بسته ممکن است GitHub ورود بخواهد.
۲. کل ZIP را استخراج کن. `qhc.exe` و DLL رمزنگاری OpenSSL باید در یک پوشه باشند.
۳. در همان پوشه PowerShell باز کن و این مسیر را اجرا کن.

```powershell
.\qhc.exe --help
.\qhc.exe hybrid-keygen private.xsk public.xpk
'تست ویندوز' | Set-Content -Encoding utf8 .\ورودی.txt
.\qhc.exe hybrid-encrypt public.xpk ورودی.txt بسته.qhc
.\qhc.exe hybrid-decrypt private.xsk بسته.qhc خروجی.txt
(Get-FileHash .\ورودی.txt).Hash -eq (Get-FileHash .\خروجی.txt).Hash
```

نتیجهٔ آخر `True` است. برای تکرار با همان کلید، فقط نام خروجی تازه بده. ابزار فایل موجود را بازنویسی نمی‌کند. اگر AAD لازم داری، یک نام فایل اضافه در پایان هر دو دستور بده. مسیرها UTF‑16 هستند و نام‌های فارسی داخل PowerShell در CI آزموده می‌شوند.

برای اندازه‌گیری سرعت روی رایانهٔ خودت، در همان پوشه `.\bench.exe` را اجرا کن. آزمون کامل بسته هم با `.\test_windows.ps1 -Qhc .\qhc.exe` در PowerShell اجرا می‌شود.

## ساخت از سورس

[MSYS2](https://www.msys2.org/) را نصب و ترمینال **UCRT64** را باز کن:

```sh
pacman -Syu
pacman -S --needed git make diffutils mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-pkgconf mingw-w64-ucrt-x86_64-openssl
git clone https://github.com/mcodersir/Q-HybridCrypt.git
cd Q-HybridCrypt
make OS=Windows_NT CC=gcc all test example bench
```

اگر MSYS2 در به‌روزرسانی خواست ترمینال را ببندی، UCRT64 را دوباره باز و به‌روزرسانی را کامل کن. باینری در `build/qhc.exe` و کتابخانه در `build/qhybridcrypt.dll` است. برای اجرا بیرون MSYS2، DLLهای وابستهٔ OpenSSL در `/ucrt64/bin` باید کنار برنامه یا در PATH باشند. بستهٔ CI وابستگی لازم برای اجرای خط فرمان را همراه دارد.

## فایل‌ها و سطح دسترسی

روی NTFS، خروجی ابتدا در فایل موقت با ACL محدود به کاربر جاری و SYSTEM ساخته و پس از موفقیت با تغییر نام بدون بازنویسی منتشر می‌شود. مقصد باید ACL ویندوز را پشتیبانی کند. خروجی موقت، فایل کلید و متن آشکار را در پوشهٔ مورد اعتماد و روی دیسک محافظت‌شده نگه دار.

اگر خطا گرفتی، اول وجود DLL، بازبودن PowerShell در مسیر بسته، وجود نداشتن فایل مقصد و یکسان بودن AAD را بررسی کن. فایل بالاتر از ۶۴ مِبی‌بایت از سقف قالب اجرایی فعلی بیرون است.

## چه چیزی روی ویندوز آزموده می‌شود؟

GitHub Actions هستهٔ C، بردارهای X-Wing، CLI و بنچمارک بومی را اجرا می‌کند. یک آزمون جداگانه از PowerShell روی بستهٔ نهایی، مسیر فارسی، ACL بذر خصوصی، AAD، خروجی برابر و جلوگیری از بازنویسی را بررسی می‌کند. تست تطابق Python، Go و Kotlin/JVM در CI لینوکس اجرا می‌شود.
