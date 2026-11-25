# NetProof

تشخیص رفتار غیرعادی در ترافیک شبکه با Machine Learning، با گزارش‌هایی که صحتشان از طریق بلاکچین قابل بررسی است.

![مقایسه‌ی روش‌های تقسیم داده](docs/figures/split_comparison.png)

## مستندات

| سند | موضوع |
|---|---|
| [گزارش فنی](docs/06-technical-report.md) | خلاصه، پاسخ پرسش‌ها، محدودیت‌ها |
| [سند طراحی](docs/01-design.md) | مسئله، راهکارهای موجود، معماری، مدل تهدید |
| [نقشه‌ی راه](docs/02-roadmap.md) | فازها |
| [گزارش داده](docs/03-data-report.md) | EDA و بررسی تعریف ویژگی‌ها |
| [گزارش آزمایش‌ها](docs/04-experiments.md) | مقایسه‌ی مدل‌ها، gas، دست‌کاری |
| [راهنمای اجرا](docs/05-running.md) | نصب، دمو، تست، API |

## ساختار

```
src/netproof/   استخراج جریان، مدل‌ها، API، worker، ممیز
contracts/      قرارداد Solidity و تست‌ها
dashboard/      رابط React و راستی‌آزمای مرورگر
experiments/    اسکریپت‌ها و نتایج خام
tests/          تست‌های Python و بردارهای مشترک سه زبان
migrations/     migrationهای دیتابیس
scripts/        اجرای محلی (Windows)
docs/           مستندات و نمودارها
```

داده، مدل آموزش‌دیده، `.env` و `.tools` در git نیستند.
