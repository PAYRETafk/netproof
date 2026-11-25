# معماری اجرایی و راهنمای اجرا

## پیش‌نیاز

| ابزار | نسخه‌ی استفاده‌شده | محل |
|---|---|---|
| Python | 3.12 | سیستم |
| Node.js | 22.23.5 (حداقل 22.13) | `.tools/node` |
| PostgreSQL | 17.7 | `.tools/pg` (پورت ۵۴۳۳، فقط localhost) |

ابزارها portable هستند؛ نصب سراسری، سرویس ویندوز یا تغییر PATH انجام نشده است.

## نصب روی سیستم تازه (Windows)

```powershell
py -3.12 -m venv .venv
```

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

```powershell
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
```

سپس Node.js 22 را در `.tools\node\` و باینری‌های [PostgreSQL 17](https://www.enterprisedb.com/download-postgresql-binaries) را در `.tools\pg\` از حالت فشرده خارج کنید و:

```powershell
npm ci --prefix contracts
```

```powershell
npm ci --prefix dashboard
```

## داده و مدل

[CICIDS2017_improved.zip](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip) را در `data\raw\` بگذارید و CSVها را در `data\raw\csv\` باز کنید. بعد به‌ترتیب:

| کار | دستور | زمان تقریبی |
|---|---|---|
| تبدیل و EDA | `python -m netproof.data.prepare` | ۱ دقیقه |
| همه‌ی آزمایش‌ها | `python -m netproof.ml.run` | حدود ۱٫۵ ساعت روی i9-9900K |
| مدل نهایی | `python -m netproof.ml.train_final` | ۱ دقیقه |
| نمودار و جدول | `python -m netproof.ml.report` | چند ثانیه |

## اجرای دمو

```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
```

این اسکریپت زنجیره‌ی محلی، قرارداد، دیتابیس **خالی**، API، worker و داشبورد را بالا می‌آورد. **هر بار دیتابیس دمو پاک می‌شود**، چون زنجیره‌ی محلی در حافظه است و این دو باید با هم شروع شوند.

```powershell
. .\.tools\demo-keys.ps1
```

```powershell
.\.venv\Scripts\python.exe -m netproof.replay --day friday --start 18:56 --limit 4000
```

داشبورد: `http://127.0.0.1:5173` · مستندات API: `http://127.0.0.1:8000/docs`. کلید ورود مقدار `NETPROOF_API_KEY` در `.tools\demo-keys.ps1` است.

راستی‌آزمایی مستقل:

```powershell
.\.venv\Scripts\python.exe -m netproof.verify --rpc http://127.0.0.1:8545 --contract $env:DEMO_CONTRACT --api http://127.0.0.1:8000
```

آزمایش دست‌کاری روی سیستم زنده (پس از هر سناریو دیتابیس را برمی‌گرداند):

```powershell
.\.venv\Scripts\python.exe experiments\tamper_experiment.py
```

توقف:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
```

## سناریوی دموی ارائه (حدود ۶ دقیقه)

1. داشبورد خالی؛ توضیح معماری.
2. بازپخش صبح جمعه بدون حمله: **هشدارهای کاذب را نشان بدهید** و علتشان (اتصال کلاینت‌ها به کنترلر دامنه) را بگویید.
3. بازپخش DDoS از ساعت ۱۸:۵۶.
4. باز کردن یک هشدار و «بررسی در همین مرورگر».
5. تغییر یک هشدار در دیتابیس و تکرار بررسی کامل.
6. محدودیت‌ها.

## تست‌ها

| بخش | دستور |
|---|---|
| Python (Backend، ML، end-to-end) | `.\.venv\Scripts\python.exe -m pytest --cov=netproof` |
| قرارداد | در `contracts`: ‏`npx hardhat test --coverage` |
| راستی‌آزمای مرورگر | در `dashboard`: ‏`npx vitest run` |

تست‌های Python دیتابیس `netproof_test` را پاک می‌کنند، نه دیتابیس دمو.

## اجزا

| جزء | فایل | وظیفه |
|---|---|---|
| استخراج جریان | `flows/extractor.py` | PCAP به ۴۵ ویژگی |
| مدل | `ml/bundle.py` | بارگذاری فقط با هش منطبق بر manifest |
| پورت‌اسکن | `fanout.py` | شمارش پورت متمایز در ۶۰ ثانیه |
| تشخیص و گزارش | `service.py` | یک تراکنش برای هر ورودی، شماره‌گذاری بدون شکاف |
| API | `api.py` | نقش‌ها، اعتبارسنجی، شواهد |
| ثبت | `worker.py` | Merkle و بلاکچین، مقاوم به قطع |
| ممیزی | `integrity/audit.py`، `verify.py` | راستی‌آزمایی مستقل |
| قرارداد | `contracts/contracts/ReportAnchor.sol` | ثبت فقط‌افزودنی |
| داشبورد | `dashboard/src/verify.ts` | همان راستی‌آزمایی در مرورگر |

`manifest.json` کنار فایل مدل است، پس هش آن جلوی خرابی و جابه‌جایی را می‌گیرد، نه مهاجمی را که هر دو فایل را عوض کند. کشف آن مورد با هش مدلِ داخل گزارش‌های ثبت‌شده و گزینه‌ی `--model-sha256` در CLI است.

## API

| مسیر | نقش |
|---|---|
| `POST /api/v1/ingest/flows`، `POST /api/v1/ingest/pcap` | ingest |
| `GET /api/v1/alerts`، `GET` و `PATCH /api/v1/alerts/{id}` | analyst |
| `GET /api/v1/reports`، `GET /api/v1/reports/{seq}` (شواهد) | analyst |
| `GET /api/v1/batches`، `/stats`، `/jobs` | analyst |
| `GET /api/v1/health`، `/chain-config` | عمومی |
