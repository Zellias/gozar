<div dir="rtl">

# گذر (Gozar)

[![build](https://github.com/Zellias/gozar/actions/workflows/build.yml/badge.svg)](https://github.com/Zellias/gozar/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/Zellias/gozar)](https://github.com/Zellias/gozar/releases/latest)

**[دانلود آخرین نسخه](https://github.com/Zellias/gozar/releases/latest)** · [English](#english)

برنامه‌ی ویندوز برای اینکه هر برنامه از مسیر خودش به اینترنت وصل بشه. مثلاً موقع استریم، OBS با اینترنت مستقیم آپلود می‌کنه، دیسکورد از کانفیگ V2Ray رد می‌شه و بازی از OpenVPN.

![صفحه‌ی مسیرها](docs/board.png)

## چه کار می‌کنه

- **مسیر جدا برای هر برنامه:** V2Ray، OpenVPN، مستقیم یا مسدود. برنامه رو بکش و بذار روی خطش.
- **حالت VPN واقعی:** یک کارت شبکه‌ی مجازی (TUN) می‌سازه و به پروکسی ویندوز دست نمی‌زنه. برنامه‌هایی که تنظیم پروکسی ندارن هم رد می‌شن.
- **چند سرور هم‌زمان:** هر خط می‌تونه سرور خودش رو داشته باشه.
- **DNS جدا:** اسم سایت از همون مسیر برنامه پرسیده می‌شه.
- **سابسکریپشن:** افزودن، به‌روزرسانی، نمایش حجم و تاریخ، و تست و مرتب‌سازی بر اساس سرعت پاسخ.
- **پنهان از استریم:** پنجره‌ی برنامه در OBS و اسکرین‌شات دیده نمی‌شه (قابل خاموش کردن).
- **آپدیت از داخل برنامه:** نسخه‌ی جدید که بیاد، دکمه‌ی «آپدیت کن» ظاهر می‌شه.

## چی پشتیبانی می‌شه

| نوع | جزئیات |
|---|---|
| لینک | `vless` `vmess` `trojan` `ss` `hysteria2`/`hy2` `tuic` `anytls` `socks` |
| ترنسپورت | TCP، WebSocket، gRPC، HTTPUpgrade، HTTP، XHTTP، mKCP |
| امنیت | TLS، Reality، رمزنگاری VLESS، ECH |
| فایل | `ovpn`، JSON خروجی Xray و sing-box |

اشتراک با فرمت Clash پشتیبانی نمی‌شه؛ از پنلت لینک نوع V2Ray رو بگیر.

## نصب و استفاده

1. فایل `Gozar-Setup-….exe` رو از [Releases](https://github.com/Zellias/gozar/releases/latest) بگیر و اجرا کن. ویندوز ۱۰ یا ۱۱، ۶۴ بیتی.
2. فایل امضای دیجیتال تجاری نداره، پس SmartScreen ممکنه هشدار بده. قبل از اجرا می‌تونی هش فایل رو با `SHA256SUMS.txt` همون نسخه مقایسه کنی.
3. VPNهای دیگه رو خاموش کن.
4. توی «سرورها» لینک سابسکریپشن، کانفیگ یا فایل `ovpn` رو اضافه کن.
5. توی «مسیرها» برنامه‌ها رو اضافه کن و روی خطشون بذار. هر برنامه‌ای که اضافه نکنی مستقیم وصل می‌شه.
6. دکمه‌ی روشن کردن رو بزن.

برنامه دسترسی مدیر می‌خواد، چون ویندوز فقط با این دسترسی اجازه‌ی ساختن کارت شبکه رو می‌ده.

## محدودیت‌ها

- سایت‌ها ممکنه از راه‌های دیگه (مشخصات IP سرور، منطقه‌ی زمانی، حساب کاربری) بفهمن از VPN استفاده می‌کنی. هیچ ابزاری نامرئی بودن رو تضمین نمی‌کنه.
- اگه هسته از کار بیفته، برنامه خودش دوباره وصل می‌شه، ولی توی اون چند لحظه برنامه‌ها مستقیم به اینترنت وصل‌ان.
- سروری که کنارش نوشته «بدون رمزنگاری»، ترافیک بین تو و سرور رو رمز نمی‌کنه.
- کانفیگ‌هایی که `allowInsecure` دارن و با Xray وصل می‌شن: گواهی‌ای که سرور موقع وصل شدن نشون می‌ده پذیرفته می‌شه. این جلوی کسی رو که همون لحظه وسط راه باشه نمی‌گیره.

## حریم خصوصی

سرورها و لینک‌ها رمزشده (DPAPI ویندوز) روی کامپیوتر خودت می‌مونن. برنامه آمار و تله‌متری نداره. خودش فقط به این‌ها وصل می‌شه: GitHub برای آپدیت، لینک سابسکریپشن تو، سرورهات، DNS و آدرس تست سرعت گوگل (`gstatic.com`).

</div>

---

## English

Gozar is a Windows app that sends each program through its own route: a V2Ray-family server, OpenVPN, the direct connection, or nowhere. It uses a TUN adapter, not the system proxy, so programs without proxy settings are covered too. The interface is in Persian.

**Install:** get `Gozar-Setup-….exe` from [Releases](https://github.com/Zellias/gozar/releases/latest) (Windows 10/11 x64). The installer is not code-signed, so SmartScreen may warn. Compare its hash with `SHA256SUMS.txt`, or check where it was built:

```
gh attestation verify Gozar-Setup-1.0.0.exe --repo Zellias/gozar
```

### How it works

```
app ──> TUN adapter ──> sing-box ──┬─> direct
                                   ├─> V2Ray-family server
                                   ├─> OpenVPN server
                                   └─> Xray ──> XHTTP / mKCP / VLESS-encryption server
```

sing-box matches each connection to the process that opened it. Names are answered with FakeIP, and the real lookup happens on that app's route. Links that sing-box cannot carry go through Xray, which dials back out through sing-box so that its own traffic never loops. Configs are passed to both cores over stdin and are not written to disk.

### Development

Needs Windows, Node.js 24 and npm.

```
cd app
npm ci
npm run core    # sing-box and Xray, pinned by SHA-256
npm test
npm start
npm run dist    # installer in dist-installer/
```

`node preview/build.js` serves the interface with sample data on http://127.0.0.1:4817.

### Releases and updates

Every push runs [build.yml](.github/workflows/build.yml): unit and end-to-end tests, the installer, then a real install, an update through the button (including a tampered download that must be refused) and a real TUN tunnel. To publish a version:

```
cd app
npm version 1.1.0 --no-git-tag-version
git commit -am "Release 1.1.0"
git tag v1.1.0
git push origin main v1.1.0
```

Installed apps check GitHub Releases at startup and every six hours. Nothing is downloaded until the user presses the button, and the file must match the SHA-512 in the release. Without a code-signing certificate, trust in updates rests on this GitHub account.

### Third-party software

| Component | License | Source |
|---|---|---|
| sing-box 1.14.13 | GPL-3.0-or-later | [source](https://github.com/SagerNet/sing-box/tree/v1.14.13) |
| Xray-core 26.12.31 | MPL-2.0 | [source](https://github.com/XTLS/Xray-core/tree/v26.12.31) |
| Electron, electron-updater | MIT | [electron](https://github.com/electron/electron), [electron-builder](https://github.com/electron-userland/electron-builder) |
| Solar Icon Set by 480 Design | CC BY 4.0 | [solar-icons.dev](https://solar-icons.dev/) |
| Vazirmatn | OFL 1.1 | [source](https://github.com/rastikerdar/vazirmatn) |

The two cores are separate, unmodified programs; their license files are installed next to them. Gozar is not affiliated with any of these projects.
