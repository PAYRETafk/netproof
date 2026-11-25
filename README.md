# NetProof

[![CI](https://github.com/PAYRETafk/netproof/actions/workflows/ci.yml/badge.svg)](https://github.com/PAYRETafk/netproof/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Network anomaly detection with blockchain-verifiable reports.** Machine learning flags unusual network flows; every report is hashed, batched into a Merkle tree and anchored in a Solidity contract, so anyone can check later that it was not changed or deleted. University project; documentation is in Persian.

<div dir="rtl">

## فهرست

1. [پروژه چیست؟](#پروژه-چیست)
2. [معماری](#معماری)
3. [روند انجام پروژه](#روند-انجام-پروژه)
4. [نتایج](#نتایج)
5. [ابزارها و دلیل انتخاب](#ابزارها-و-دلیل-انتخاب)
6. [نصب و راه‌اندازی](#نصب-و-راه‌اندازی)
7. [آموزش استفاده](#آموزش-استفاده)
8. [تست‌ها](#تست‌ها)
9. [مشکلات و محدودیت‌ها](#مشکلات-و-محدودیت‌ها)
10. [ساختار مخزن و مستندات](#ساختار-مخزن-و-مستندات)
11. [لایسنس](#لایسنس)

## پروژه چیست؟

NetProof به دو پرسش جواب می‌دهد:

1. **آیا این ترافیک شبکه غیرعادی است؟** جریان‌های شبکه (flow) با چند مدل Machine Learning و یک قاعده‌ی شمارشی بررسی می‌شوند و برای موارد مشکوک هشدار ساخته می‌شود.
2. **از کجا بدانیم گزارش‌ها بعداً دست‌کاری نشده‌اند؟** اولین کار مهاجمی که به سرور نفوذ کرده پاک‌کردن رد پاست. هش هر گزارش در یک درخت Merkle قرار می‌گیرد و ریشه‌ی درخت در یک قرارداد هوشمند ثبت می‌شود. پس از آن، تغییر، حذف یا جعل گزارش کشف می‌شود؛ حتی اگر مهاجم دسترسی کامل به دیتابیس داشته باشد.

بخش‌ها چند پروژه‌ی جدا نیستند. نقطه‌ی اتصال، خودِ گزارش است: هر گزارش هش مدل، هش ویژگی‌های ورودی، آستانه‌ها و شماره‌ی ترتیبی دارد. یعنی آنچه روی زنجیره قابل بررسی است این است که «کدام مدل با کدام ورودی چه تصمیمی گرفت».

![نمای کلی داشبورد](docs/images/dashboard-overview.jpg)

## معماری

</div>

```mermaid
flowchart LR
  P[PCAP / replayed flows] --> X[Feature extraction]
  X --> A[FastAPI]
  A --> M["LightGBM + Isolation Forest + FanOut"]
  M --> R[Report + SHA-256]
  R --> D[(PostgreSQL)]
  D --> W[Anchor worker: Merkle tree]
  W --> C[ReportAnchor contract]
  D --> A
  A --> U[React dashboard]
  C -. independent verification over RPC .-> U
  C -. independent verification .-> V[CLI verifier]
```

<div dir="rtl">

**مسیر یک هشدار:** جریان ← استخراج ویژگی ← امتیاز مدل‌ها ← گزارش و هش ← درخت Merkle ← تراکنش ← نمایش و راستی‌آزمایی.

داشبورد و CLI ریشه‌ها را **مستقیم از زنجیره** می‌خوانند و همه چیز را خودشان دوباره هش می‌کنند. اگر سرور هک شده باشد، نتیجه‌ی محاسبه‌ی خودِ سرور قابل اعتماد نیست.

## روند انجام پروژه

| مرحله | چه کاری انجام شد | خروجی |
|---|---|---|
| ۱. طراحی | بررسی راهکارهای موجود، مدل تهدید، انتخاب دیتاست و فناوری | [سند طراحی](docs/01-design.md) |
| ۲. داده | تحلیل ۲٫۱ میلیون جریان، ۴۵ ویژگی، نوشتن استخراج‌گر جریان از PCAP | [گزارش داده](docs/03-data-report.md) |
| ۳. Machine Learning | هفت الگوریتم، چهار پروتکل ارزیابی، ablation | [گزارش آزمایش‌ها](docs/04-experiments.md) |
| ۴. قرارداد | Solidity فقط‌افزودنی، اندازه‌گیری gas | [ReportAnchor.sol](contracts/contracts/ReportAnchor.sol) |
| ۵. Backend | API، دیتابیس، worker مقاوم به قطع | [api.py](src/netproof/api.py) |
| ۶. داشبورد و CLI | نمایش هشدار، راستی‌آزمایی در مرورگر | [verify.ts](dashboard/src/verify.ts) |
| ۷. آزمایش یکپارچه | دست‌کاری سیستم زنده در ۱۳ سناریو | [tamper_experiment.py](experiments/tamper_experiment.py) |

**بخش‌هایی که از صفر نوشته شد:** استخراج‌گر جریان، آستانه‌ی boxplot، Isolation Forest، درخت Merkle، آشکارساز پورت‌اسکن، ممیز (Python و TypeScript) و قرارداد، بدون کتابخانه‌ی آماده.

**اشتباه‌ها و اصلاح‌هایی که در مسیر پیش آمد:**

- تست‌ها نشان دادند ورودی NaN به‌جای خطای ۴۲۲ باعث خطای ۵۰۰ می‌شود؛ اصلاح شد.
- recall صفرِ رگرسیون لجستیک را اول به اشباع احتمال‌ها نسبت دادیم. با امتیاز خام هم تکرار شد، پس رفتار واقعی مدل بود.
- فکر می‌کردیم ردیف‌های تکراری علت خوش‌بینی تقسیم تصادفی‌اند. داده نشان داد نیستند (سهم آن‌ها در هر دو تقسیم حدود ۴۴٪ است).
- مدل‌ها در آستانه‌ی سخت‌گیرانه پورت‌اسکن را نمی‌گرفتند؛ آشکارساز FanOut بعد از دیدن این نتیجه اضافه شد (پیامدش در [محدودیت‌ها](#مشکلات-و-محدودیت‌ها)).
- در اولین اجرای آزمایش دست‌کاری، دو سناریو «کشف نشد» چون مقدار جدید با قبلی یکی بود و چیزی عوض نشده بود؛ سناریو اصلاح شد.

## نتایج

دیتاست: CICIDS2017 اصلاح‌شده، ۲٬۰۹۹٬۹۷۶ جریان (۲۴٪ حمله). آستانه‌ها همیشه از داده‌ی validation می‌آیند. جدول‌های کامل: [tables.md](experiments/results/tables.md).

### ۱. یافته‌ی اصلی: تقسیم تصادفی گمراه‌کننده است

![مقایسه‌ی روش‌های تقسیم](docs/figures/split_comparison.png)

| مدل | PR-AUC تصادفی | PR-AUC زمانی | PR-AUC روزهای دیده‌نشده | recall روزهای دیده‌نشده (آستانه‌ی ۰٫۱٪) |
|---|---|---|---|---|
| رگرسیون لجستیک | 0.992 | 0.974 | 0.609 | 29.1% |
| Random Forest | 1.000 | 1.000 | 0.895 | 29.2% |
| LightGBM | 1.000 | 1.000 | 0.927 | 29.2% |

مدلی که با تقسیم تصادفی «بی‌نقص» است، روی حمله‌هایی که در آموزش ندیده فقط ۲۹٪ را می‌گیرد؛ و آن هم تقریباً همه DDoS است.

### ۲. تشخیص ناهنجاری بدون برچسب حمله

آموزش فقط با ترافیک عادی دوشنبه، آزمون سه‌شنبه تا جمعه:

| مدل | PR-AUC | recall (آستانه‌ی ۱٪) | FPR واقعی | هشدار کاذب در ساعت |
|---|---|---|---|---|
| Boxplot (خط پایه) | 0.747 | 12.4% | 1.50% | 561 |
| Isolation Forest (پیاده‌سازی خودمان) | 0.831 ± 0.006 | 45.5% | 1.98% | 742 |
| Isolation Forest (sklearn) | 0.835 ± 0.006 | 45.6% | 2.06% | 770 |
| Autoencoder | 0.848 ± 0.026 | 54.6% | 1.93% | 722 |
| One-Class SVM تقریبی | **0.879 ± 0.017** | **62.0%** | 1.86% | 694 |

بازه‌های اطمینان هم‌پوشانی دارند، پس ترتیب مدل‌ها قطعی نیست. پیاده‌سازی خودمان از Isolation Forest با sklearn هم‌ارز است.

![recall هر حمله](docs/figures/families_a.png)

### ۳. حمله‌ای که مدل هرگز ندیده

هر بار یک خانواده‌ی حمله از آموزش حذف شد (recall درصدی، آستانه‌ی ۱٪):

![حمله‌ی کنارگذاشته](docs/figures/protocol_c_1.png)

### ۴. سیستم نهایی روی پنجشنبه و جمعه

آموزش روی دوشنبه تا چهارشنبه:

| آشکارساز | recall | precision | FPR | هشدار کاذب در ساعت |
|---|---|---|---|---|
| LightGBM | 29.2% | 99.6% | 0.07% | 26 |
| Isolation Forest | 1.2% | 88.2% | 0.09% | 32 |
| FanOut (پورت‌اسکن) | 70.4% | 98.2% | 0.71% | 257 |
| ترکیب بدون FanOut | 30.3% | 99.1% | 0.16% | 58 |
| **ترکیب هر سه** | **99.6%** | 98.5% | 0.86% | 311 |

**این جدول را با احتیاط بخوانید:** FanOut پس از دیدن نتیجه‌ی همین روزها اضافه شد، بیش از ۹۹٪ حمله‌های این دو روز پورت‌اسکن و DDoS هستند، و Botnet صفر و Web Attack حدود ۳٪ گرفته می‌شود.

### ۵. کشف دست‌کاری روی سیستم زنده

با دسترسی superuser به دیتابیس و ۳٬۰۴۲ گزارش ثبت‌شده:

| سناریو | نتیجه |
|---|---|
| تغییر محتوای گزارش | کشف، با شماره‌ی دقیق گزارش |
| تغییر محتوا و هش ذخیره‌شده | کشف؛ فقط دسته مشخص می‌شود |
| حذف، شماره‌گذاری دوباره، جابه‌جایی، جعل | کشف |
| تغییر یا حذف ردیف هشدارِ نمایش‌داده‌شده | کشف |
| تغییر مجاز (وضعیت رسیدگی) | هشدار کاذب نداد |
| تغییر **پیش از** ثبت روی زنجیره | **کشف نمی‌شود** (طبق انتظار) |

هر ۱۱ دست‌کاری پس از ثبت کشف شد و ۲ حالت سالم خطا نداد.

![کشف دست‌کاری در مرورگر](docs/images/dashboard-tampering.jpg)

### ۶. هزینه‌ی ثبت

![هزینه‌ی gas](docs/figures/gas.png)

ثبت تک‌تک حدود ۵۱٬۰۰۰ gas برای هر گزارش هزینه دارد؛ یک دسته‌ی Merkle حدود ۸۲٬۰۰۰، مستقل از تعداد گزارش. نقطه‌ی سربه‌سر ۲ گزارش است و در دسته‌ی ۱٬۰۲۴تایی هزینه ۶۳۷ برابر کمتر می‌شود.

## ابزارها و دلیل انتخاب

| بخش | انتخاب | چرا | جایگزین و دلیل رد |
|---|---|---|---|
| دیتاست | [CICIDS2017 اصلاح‌شده](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html) | یک روز کامل ترافیک عادی، حمله‌های متنوع، برچسب مستند | نسخه‌ی اصلی خطای مستند دارد؛ NSL-KDD قدیمی است |
| زبان ML و Backend | Python 3.12 | یک زبان برای آموزش و اجرا، اختلاف کمتر | — |
| مدل‌ها | scikit-learn، LightGBM، PyTorch | مدل‌های قوی داده‌ی جدولی و Autoencoder روی CPU | — |
| PCAP | Scapy | خواندن بسته‌ها در Python | — |
| API | FastAPI | اعتبارسنجی و OpenAPI خودکار | Flask این‌ها را پیش‌فرض ندارد؛ Django سنگین‌تر از نیاز |
| دیتابیس | PostgreSQL 17 | تراکنش، قفل ردیف، JSONB، نوشتن هم‌زمان API و worker | SQLite در نوشتن هم‌زمان محدود است؛ MongoDB برای داده‌ی رابطه‌ای نامناسب |
| migration | SQLAlchemy + Alembic | تغییر ساختار قابل تکرار | — |
| قرارداد | Solidity 0.8.28 + Hardhat 3 | روی Windows بدون WSL کار می‌کند | برای Foundry روی Windows معمولاً WSL توصیه می‌شود |
| سریال‌سازی | RFC 8785 + SHA-256 | هش یکسان در هر زبان | JSON معمولی ترتیب و قالب ثابت ندارد |
| ساختار ثبت | درخت Merkle | هزینه‌ی ثابت برای هر دسته | ثبت تک‌تک گران‌تر است |
| داشبورد | React + TypeScript + Vite | راستی‌آزمایی مستقل در مرورگر | Streamlit این کار را سخت می‌کند |
| تست | pytest، Hypothesis، Mocha، Vitest | تست ویژگی‌محور و تست سه زبان با بردار مشترک | — |

**چرا بلاکچین؟** برای یک سازمان تنها، مهر زمانی RFC 3161 شاید ساده‌تر و کافی باشد. بلاکچین وقتی توجیه دارد که چند طرف به هم اعتماد کامل ندارند. مقایسه‌ی کامل در [سند طراحی](docs/01-design.md).

## نصب و راه‌اندازی

این راهنما برای Windows و PowerShell است. پیش‌نیاز: Python 3.12، Git، Node.js 22.13 یا بالاتر، PostgreSQL 17.

**۱. دریافت کد و کتابخانه‌های Python**

</div>

```powershell
git clone https://github.com/PAYRETafk/netproof.git
cd netproof
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
```

<div dir="rtl">

**۲. Node.js و PostgreSQL قابل‌حمل**

اسکریپت‌ها PostgreSQL را در `.tools\pg\pgsql` انتظار دارند. [باینری zip نسخه‌ی ۱۷](https://www.enterprisedb.com/download-postgresql-binaries) را در `.tools\pg` باز کنید. اگر Node.js 22 روی سیستم نصب نیست، [نسخه‌ی zip](https://nodejs.org/en/download) را در `.tools\node` باز کنید.

</div>

```powershell
npm ci --prefix contracts
npm ci --prefix dashboard
cd contracts
npx hardhat build
cd ..
```

<div dir="rtl">

**۳. دیتاست (حدود ۳۴۴ مگابایت) و آموزش مدل**

دیتاست در این مخزن نیست. فایل را دانلود و CSVها را باز کنید:

</div>

```powershell
New-Item -ItemType Directory -Force data\raw\csv
curl.exe -L -o data\raw\CICIDS2017_improved.zip https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip
tar.exe -xf data\raw\CICIDS2017_improved.zip -C data\raw\csv
.\.venv\Scripts\python.exe -m netproof.data.prepare
.\.venv\Scripts\python.exe -m netproof.ml.train_final
```

<div dir="rtl">

**۴. اجرای کل سیستم**

</div>

```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
```

<div dir="rtl">

این دستور PostgreSQL، زنجیره‌ی محلی، قرارداد، API، worker و داشبورد را بالا می‌آورد.

> **توجه:** هر اجرا دیتابیس دمو را **پاک می‌کند**، چون زنجیره‌ی محلی در حافظه است و باید همراه دیتابیس از نو شروع شود.

## آموزش استفاده

**فرستادن ترافیک:** بارگذاری کلیدها و بازپخش جریان‌های واقعیِ دیده‌نشده:

</div>

```powershell
. .\.tools\demo-keys.ps1
.\.venv\Scripts\python.exe -m netproof.replay --day friday --limit 4000
.\.venv\Scripts\python.exe -m netproof.replay --day friday --start 17:51 --limit 6000
.\.venv\Scripts\python.exe -m netproof.replay --day friday --start 18:56 --limit 4000
```

<div dir="rtl">

خط اول ترافیک عادی، بعدی پورت‌اسکن و آخری DDoS است.

**داشبورد:** آدرس `http://127.0.0.1:5173`. کلید ورود، مقدار `NETPROOF_API_KEY` در `.tools\demo-keys.ps1` است.

| زبانه | کاربرد |
|---|---|
| وضعیت سیستم | تعداد جریان، هشدار، گزارش‌های در انتظار ثبت، مدل فعال |
| هشدارها | فیلتر، جزئیات، امتیاز هر آشکارساز، رسیدگی، بررسی صحت تک‌گزارش |
| صحت گزارش‌ها | ممیزی کامل در مرورگر و فهرست دسته‌های ثبت‌شده |
| نتایج مدل‌ها | خلاصه‌ی آزمایش‌ها |

![جزئیات یک هشدار](docs/images/dashboard-alert.jpg)

**بارگذاری PCAP خودتان:**

</div>

```powershell
curl.exe -X POST -H "X-API-Key: $env:NETPROOF_INGEST_KEY" -F "file=@capture.pcap" http://127.0.0.1:8000/api/v1/ingest/pcap
```

<div dir="rtl">

**راستی‌آزمایی مستقل با CLI** (کد خروج ۰ = سالم، ۱ = دست‌کاری، ۲ = بررسی ممکن نبود):

</div>

```powershell
.\.venv\Scripts\python.exe -m netproof.verify --rpc http://127.0.0.1:8545 --contract $env:DEMO_CONTRACT --api http://127.0.0.1:8000
```

<div dir="rtl">

**آزمایش دست‌کاری** (پس از هر سناریو دیتابیس را برمی‌گرداند):

</div>

```powershell
.\.venv\Scripts\python.exe experiments\tamper_experiment.py
```

<div dir="rtl">

**تکرار آزمایش‌های ML** (حدود ۱٫۵ ساعت روی i9-9900K) و ساخت نمودارها:

</div>

```powershell
.\.venv\Scripts\python.exe -m netproof.ml.run
.\.venv\Scripts\python.exe -m netproof.ml.report
```

<div dir="rtl">

**API:** مستندات تعاملی در `http://127.0.0.1:8000/docs`.

| مسیر | نقش لازم |
|---|---|
| `POST /api/v1/ingest/flows` و `/ingest/pcap` | ingest |
| `GET /api/v1/alerts` و `GET`/`PATCH /alerts/{id}` | analyst |
| `GET /api/v1/reports` و `/reports/{seq}` | analyst |
| `GET /api/v1/batches`، `/stats`، `/jobs` | analyst |
| `GET /api/v1/health`، `/chain-config` | عمومی |

**توقف:**

</div>

```powershell
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
```

<div dir="rtl">

جزئیات بیشتر در [راهنمای اجرا](docs/05-running.md).

## تست‌ها

| بخش | تعداد | پوشش |
|---|---|---|
| Python: واحد، API با Postgres واقعی، end-to-end با Hardhat واقعی | ۱۰۷ | API ‏۹۷٪، service ‏۱۰۰٪، chain ‏۹۵٪ |
| قرارداد Solidity | ۱۶ | ۱۰۰٪ خط و دستور |
| راستی‌آزمای مرورگر | ۱۳ | — |

</div>

```powershell
.\.venv\Scripts\python.exe -m pytest --cov=netproof
cd contracts; npx hardhat test --coverage; cd ..
cd dashboard; npx vitest run; cd ..
```

<div dir="rtl">

پیش از تست‌های Python یک‌بار `scripts\pg-init.ps1` را اجرا کنید. این تست‌ها فقط دیتابیس `netproof_test` را پاک می‌کنند.

## مشکلات و محدودیت‌ها

**داده و مدل**

- فقط یک دیتاست آزمایشگاهی از ۲۰۱۷؛ تعمیم به شبکه‌ی دیگر سنجیده نشده است.
- Botnet، SSH-Patator و Web Attack روی داده‌ی دیده‌نشده تقریباً تشخیص داده نمی‌شوند.
- FanOut پس از دیدن نتیجه‌ی آزمون اضافه شد، پس بهبود از ۳۰٪ به ۹۹٫۶٪ یک نتیجه‌ی کور نیست.
- هشدار کاذب زیاد است: صبح جمعه ۵۳۷ هشدار از ۶٬۰۰۰ جریان عادی آمد، بیشتر از کلاینت‌هایی که به چند پورت کنترلر دامنه وصل می‌شدند. آستانه را از روی داده‌ی آزمون تنظیم نکردیم.
- نسبت حمله در دیتاست غیرواقعی است. با نسبت ۱ حمله در ۱۰٬۰۰۰ جریان، precision سیستم نهایی حدود **۱٫۱٪** می‌شد.
- نتیجه به تصمیم درباره‌ی برچسب «Attempted» حساس است: PR-AUC از 0.892 به 0.989 می‌رسد.
- یکسان‌بودن دقیق استخراج‌گر ما با CICFlowMeter ثابت نشده، چون PCAP اصلی پردازش نشد.
- حمله‌ی سازگار با مدل (evasion و poisoning) بررسی نشد.

**بلاکچین و صحت**

- دمو روی زنجیره‌ی محلیِ تحت کنترل خودمان است و **امنیت واقعی نمی‌دهد**؛ روی testnet عمومی مستقر نشده است.
- بلاکچین درستی گزارش در لحظه‌ی ثبت را ثابت نمی‌کند؛ فقط تغییر پس از ثبت را نشان می‌دهد.
- بازه‌ی میان ساخت گزارش و ثبت آن محافظت ندارد.
- اگر مهاجم هش ذخیره‌شده را هم عوض کند، دست‌کاری کشف می‌شود ولی محل دقیق آن در دسته معلوم نمی‌شود.

**سیستم**

- حالت FanOut در حافظه‌ی یک پردازه است و با راه‌اندازی مجدد از بین می‌رود.
- TLS، محدودیت نرخ درخواست و چرخش کلید پیاده نشده؛ این یک نمونه‌ی پژوهشی است و برای استفاده‌ی عملیاتی نیست.
- توضیح هشدار فاصله از ترافیک عادی را توصیف می‌کند و علت تصمیم مدل را ثابت نمی‌کند. LLM پیاده نشده است.

فهرست کامل در [گزارش فنی](docs/06-technical-report.md).

## ساختار مخزن و مستندات

</div>

```text
src/netproof/   feature extraction, models, API, worker, auditor
contracts/      Solidity contract and tests
dashboard/      React UI and in-browser verifier
experiments/    experiment scripts and raw results
tests/          Python tests and vectors shared by three languages
migrations/     database migrations
scripts/        local run scripts (Windows)
docs/           documentation and figures
```

<div dir="rtl">

| سند | موضوع |
|---|---|
| [گزارش فنی](docs/06-technical-report.md) | جمع‌بندی، پاسخ پرسش‌ها، محدودیت‌ها |
| [سند طراحی](docs/01-design.md) | راهکارهای موجود، معماری، مدل تهدید، منابع |
| [نقشه‌ی راه](docs/02-roadmap.md) | فازهای پروژه |
| [گزارش داده](docs/03-data-report.md) | EDA و بررسی تعریف ویژگی‌ها |
| [گزارش آزمایش‌ها](docs/04-experiments.md) | مقایسه‌ی کامل مدل‌ها |
| [راهنمای اجرا](docs/05-running.md) | نصب، دمو، تست |

بخش عمده‌ی طراحی، کد و متن این پروژه با کمک دستیار هوش مصنوعی (Claude) تولید شده است.

## لایسنس

کد این مخزن با [مجوز MIT](LICENSE) منتشر می‌شود. دلیل انتخاب: برای کار دانشگاهی ساده و باز است و برخلاف Apache-2.0 با GPL-2.0 (مجوز Scapy) سازگار است.

- کتابخانه‌ی **Scapy** (خواندن PCAP) مجوز GPL-2.0 دارد و psycopg مجوز LGPL-3.0. این کتابخانه‌ها در مخزن نیستند و جدا نصب می‌شوند؛ اگر بسته‌ای شامل Scapy توزیع کنید، شرایط GPL بر آن بسته اعمال می‌شود.
- دیتاست بخشی از این مخزن نیست. سایت آن مجوزی اعلام نکرده است؛ پیش از استفاده یا بازنشر، شرایط ناشر را بررسی کنید.

</div>
