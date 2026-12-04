# اتصال برنامه‌ها به هستهٔ C

همهٔ مسیرها از بافر بایت برای پیام، کلید و AAD استفاده می‌کنند. هسته ابتدا اصالت را بررسی می‌کند و سپس بافر متن آشکار را برمی‌گرداند. آداپتورها بافر خروجی را کپی و حافظهٔ سمت C را آزاد می‌کنند. نگه‌داری و پاک‌کردن نسخه‌های کپی‌شدهٔ کلید و متن در زبان میزبان با برنامه است.

ساخت لینوکس `build/libqhybridcrypt.so` و ساخت ویندوز `build/qhybridcrypt.dll` و کتابخانهٔ import تولید می‌کند. OpenSSL 3.5 یا بالاتر در زمان اجرا لازم است. تست خودکار آداپتورهای Python، Go و Kotlin/JVM در لینوکس اجرا می‌شود.

## C11

```sh
make example
```

توابع `qhc_hybrid_keygen`، `qhc_hybrid_seal`، `qhc_hybrid_open` و `qhc_free` در [هدر عمومی](../include/qhybridcrypt.h) تعریف شده‌اند. [مثال C](../examples/basic.c) بذر کلید خصوصی متعلق به فراخوان را بعد از استفاده پاک می‌کند.

## Python

Python 3 از `ctypes` کتابخانهٔ استاندارد استفاده می‌کند. نمونه را از ریشهٔ مخزن یا پوشهٔ بستهٔ لینوکس اجرا کن.

```sh
export PYTHONPATH="$PWD/bindings/python"
python3 - <<'PY'
from qhybridcrypt import HybridCrypt
qhc = HybridCrypt("build/libqhybridcrypt.so")
private, public = qhc.keygen()
envelope = qhc.seal(public, b"hello", b"record/1")
assert qhc.open(private, envelope, b"record/1") == b"hello"
PY
```

## Go

ماژول Go از cgo استفاده می‌کند. در لینوکس، Go 1.20 یا بالاتر، کامپایلر C و هدرهای بومی لازم‌اند. پیونددهنده کتابخانه را در `build/` می‌جوید. آن مسیر را به مسیر بارگذار پویا اضافه کن یا کتابخانه را در مسیر سیستمی نصب کن. از یک ماژول جداگانه می‌توانی ماژول محلی را با دستور `replace` در `go.mod` معرفی کنی.

```go
import qhc "github.com/mcodersir/Q-HybridCrypt/bindings/go"
```

`qhc.Keygen()` کلید خصوصی، کلید عمومی و خطا را برمی‌گرداند. برای رمزگذاری و رمزگشایی به‌ترتیب `qhc.Seal(public, message, aad)` و `qhc.Open(private, envelope, aad)` را صدا بزن و قبل از استفاده از خروجی خطا را بررسی کن.

## Kotlin/JVM

نمونه روی لینوکس ۶۴ بیتی به JVM، کامپایلر Kotlin و JNA 5.17.0 نیاز دارد. فایل [HybridCrypt.kt](../bindings/kotlin/HybridCrypt.kt) را همراه پروژه کامپایل و JAR مربوط به JNA را در classpath ساخت و اجرا وارد کن.

```kotlin
import qhybridcrypt.HybridCrypt

val qhc = HybridCrypt("build/libqhybridcrypt.so")
val keys = qhc.keygen()
val aad = "record/1".encodeToByteArray()
val box = qhc.seal(keys.publicKey, "hello".encodeToByteArray(), aad)
check(qhc.open(keys.privateKey, box, aad).decodeToString() == "hello")
keys.privateKey.fill(0)
```

## آزمون تبادل بین زبان‌ها

```sh
JNA_JAR=/absolute/path/to/jna.jar make test-bindings
```

مسیر اجرایی Python، Go، Kotlin و Java باید در PATH باشد. با `GO` و `KOTLINC` می‌توان مسیر کامپایلرها را تعیین کرد. آزمون یک نمونهٔ باینری را از خط فرمان C به Python، سپس Go و Kotlin/JVM می‌رساند و در پایان آن را با CLI باز می‌کند.
