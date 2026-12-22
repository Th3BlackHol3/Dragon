# Dragon v1.1.0 — সম্পূর্ণ বাংলা ব্যবহার নির্দেশিকা

এই নির্দেশিকা Dragon v1.1.0-এর বর্তমান CLI ও OAST workflow অনুযায়ী লেখা। Dragon কেবল অনুমোদিত নিরাপত্তা পরীক্ষার জন্য ব্যবহার করুন। প্রতিটি scan-এ `--authorized` এবং `--allow-domain` বাধ্যতামূলক।

## ১. ইনস্টল ও চালু

Linux:

```bash
chmod +x ./dragon-linux-amd64
./dragon-linux-amd64 version
./dragon-linux-amd64 --help
./dragon-linux-amd64 scan --help
```

Windows PowerShell:

```powershell
.\dragon-windows-amd64.exe version
.\dragon-windows-amd64.exe --help
.\dragon-windows-amd64.exe scan --help
```

ইন্টারঅ্যাকটিভ সেটআপ:

```bash
dragon interactive
```

## ২. Target নির্বাচন

একটি URL:

```bash
dragon scan \
  --target 'https://app.example.com/search?q=test' \
  --allow-domain example.com \
  --authorized \
  --mode xss
```

URL list (`targets.txt`):

```text
https://app.example.com/
https://app.example.com/search?q=test
https://api.example.com/status
```

```bash
dragon scan \
  --urls targets.txt \
  --allow-domain example.com \
  --authorized \
  --mode xss
```

Domain discovery:

```bash
dragon scan \
  --domain example.com \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --depth 3
```

Domain scan-এ Katana ও URLFinder ইনস্টল করা থাকলে Dragon সেগুলো ব্যবহার করবে। এগুলো Dragon executable-এর সঙ্গে bundled নয়।

## ৩. XSS ও SSRF একসঙ্গে চালানো

একই scan-এ reflected XSS এবং SSRF input test চালাতে:

```bash
dragon scan \
  --target 'https://app.example.com/search?q=seed&url=seed' \
  --allow-domain example.com \
  --authorized \
  --mode xss,ssrf \
  --payload-ssrf ./payloads/ssrf.txt
```

XSS-এর জন্য Dragon-এর harmless reflection marker ব্যবহার করতে চাইলে `--payload-xss` বাদ দেওয়া যায়। নিজের XSS test marker list থাকলে:

```bash
--payload-xss ./payloads/xss.txt
```

SSRF mode-এর জন্য `--payload-ssrf` payload file দিতে হবে। Callback placeholder না থাকলে এটি reflection-only check করবে।

## ৪. Blind XSS

`blind-xss.txt` ফাইলে অনুমোদিত callback template লিখুন। Template-এ `{{CALLBACK}}` অথবা `{{CALLBACK_HOST}}` থাকতে হবে।

উদাহরণ:

```text
https://{{CALLBACK_HOST}}/dragon-blind-xss-check
```

চালান:

```bash
dragon scan \
  --target 'https://app.example.com/approved-input' \
  --allow-domain example.com \
  --authorized \
  --mode blind-xss \
  --payload-blind-xss ./payloads/blind-xss.txt \
  --oast-domain oast.pro
```

Blind XSS template-এ `{{CALLBACK}}` দিলে Dragon সম্পূর্ণ HTTPS callback URL বসাবে। `{{CALLBACK_HOST}}` দিলে শুধু unique hostname বসাবে।

**মনে রাখবেন:** Blind XSS callback পাওয়া মানেই JavaScript execute হয়েছে—এটি নিশ্চিত নয়। Callback browser বা অন্য কোনো HTTP/DNS lookup থেকেও আসতে পারে। Browser-based execution verification আলাদা ধাপ।

## ৫. SSRF এবং Blind SSRF

### SSRF — OAST callback ছাড়া reflection check

```bash
dragon scan \
  --target 'https://app.example.com/fetch?url=seed' \
  --allow-domain example.com \
  --authorized \
  --mode ssrf \
  --payload-ssrf ./payloads/ssrf-reflection.txt
```

### SSRF — Interactsh callback correlation-সহ

`ssrf.txt`-এ callback placeholder দিন:

```text
{{CALLBACK}}
```

```bash
dragon scan \
  --target 'https://app.example.com/approved-fetch?url=seed' \
  --allow-domain example.com \
  --authorized \
  --mode ssrf \
  --payload-ssrf ./payloads/ssrf.txt \
  --oast-domain oast.pro
```

### Blind SSRF

`blind-ssrf.txt`:

```text
{{CALLBACK}}
```

```bash
dragon scan \
  --target 'https://app.example.com/approved-fetch?url=seed' \
  --allow-domain example.com \
  --authorized \
  --mode blind-ssrf \
  --payload-blind-ssrf ./payloads/blind-ssrf.txt \
  --oast-domain oast.pro
```

`{{CALLBACK}}` সম্পূর্ণ HTTP callback URL দিয়ে প্রতিস্থাপিত হবে। DNS-ভিত্তিক template-এর জন্য `{{CALLBACK_HOST}}` ব্যবহার করুন।

## ৬. Interactsh OAST — স্বয়ংক্রিয় ব্যবস্থা

Blind XSS, callback-based SSRF, Blind SSRF এবং CMDI callback testing-এ Dragon নিজেই:

1. Interactsh client session তৈরি করে।
2. প্রতিটি input point-এর জন্য আলাদা unique callback hostname তৈরি করে।
3. Payload-এর `{{CALLBACK}}` / `{{CALLBACK_HOST}}` placeholder প্রতিস্থাপন করে।
4. নির্বাচিত Interactsh server-এ স্বয়ংক্রিয়ভাবে polling করে।
5. Callback token অনুযায়ী interaction-কে সঠিক URL, parameter ও finding-এর সঙ্গে যুক্ত করে।
6. Scan request শেষ হওয়ার পর built-in ২০ সেকেন্ড callback সংগ্রহ করে।

ব্যবহারকারীর শুধু Interactsh server hostname দিতে হবে:

```bash
--oast-domain oast.pro
```

Self-hosted authenticated Interactsh server হলে ঐচ্ছিক:

```bash
--oast-domain interactsh.example.net \
--oast-token YOUR_AUTH_TOKEN
```

নিচের পুরোনো option-গুলো আর নেই এবং ব্যবহার করতে হবে না:

```text
--oast-url
--oast-listen
--oast-wait
```

Dragon নিজস্ব callback listener চালায় না এবং reverse proxy/public callback URL configure করতে হয় না। Interactsh server hostname-এ `https://`, path, query string বা port দেবেন না।

## ৭. OS Command Injection callback test

Dragon command payload নিজে তৈরি করে না। কেবল নিজের অনুমোদিত, non-destructive template সরবরাহ করুন।

`cmdi.txt`-এ user-authored template-এ `{{CALLBACK}}` অথবা `{{CALLBACK_HOST}}` থাকতে হবে।

```bash
dragon scan \
  --target 'https://app.example.com/approved-test-input' \
  --allow-domain example.com \
  --authorized \
  --mode cmdi \
  --payload-cmdi ./payloads/cmdi.txt \
  --oast-domain oast.pro
```

Callback পাওয়া গেলে তা OOB interaction প্রমাণ করে; এটি একাই command execution-এর সম্পূর্ণ প্রমাণ নয়।

## ৮. একাধিক Mode

শুধু XSS ও SSRF একসঙ্গে:

```bash
--mode xss,ssrf
```

Blind XSS ও Blind SSRF একসঙ্গে:

```bash
--mode blind-xss,blind-ssrf \
--payload-blind-xss ./payloads/blind-xss.txt \
--payload-blind-ssrf ./payloads/blind-ssrf.txt \
--oast-domain oast.pro
```

সব mode:

```bash
--mode all
```

`all` ব্যবহার করলে XSS ছাড়া বাকি mode-গুলোর উপযুক্ত payload file দিতে হবে: `--payload-blind-xss`, `--payload-ssrf`, `--payload-blind-ssrf`, `--payload-cmdi`। Callback template ব্যবহৃত হলে `--oast-domain` দিতে হবে।

## ৯. Input surface নির্বাচন

নির্বাচিত header value পরীক্ষা:

```bash
--test-headers 'User-Agent,Referer,X-Correlation-ID'
```

অতিরিক্ত request header:

```bash
--headers 'X-Engagement: dragon-test;Accept: application/json'
```

Static HTML form test বন্ধ:

```bash
--forms=false
```

JSON body template (`body.json`):

```json
{
  "query": "{{FUZZ}}",
  "page": 1
}
```

```bash
dragon scan \
  --target https://app.example.com/api/search \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --body-template body.json \
  --body-content-type application/json
```

Body template-এ `{{FUZZ}}` থাকতে হবে। Body template request POST হিসেবে পাঠানো হয়।

## ১০. Request control

```bash
dragon scan \
  --target https://app.example.com/ \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --concurrency 3 \
  --rate-limit 1 \
  --timeout 15s \
  --retries 1 \
  --max-requests 300
```

| Option | কাজ | Default / সীমা |
|---|---|---|
| `--concurrency` | Parallel worker | 5; সর্বোচ্চ 50 |
| `--rate-limit` | প্রতি সেকেন্ডে request | 2; সর্বোচ্চ 25 |
| `--timeout` | প্রতি request timeout | 10s; সর্বোচ্চ 2m |
| `--retries` | Network retry | 1; সর্বোচ্চ 3 |
| `--max-requests` | Dragon-এর নিজস্ব request budget | 500; সর্বোচ্চ 10,000 |
| `--depth` | Katana crawl depth | 3; সর্বোচ্চ 5 |

Katana/URLFinder-এর নিজস্ব discovery request Dragon-এর `--max-requests`-এর মধ্যে গণনা হয় না।

## ১১. Proxy, TLS ও internal target

```bash
--proxy http://127.0.0.1:8080
--no-redirect
--insecure-tls
```

Private/loopback target ডিফল্টভাবে বন্ধ। অনুমোদিত internal assessment-এ:

```bash
--allow-private-targets
```

Proxy ব্যবহারেও remote DNS destination যাচাইয়ের সীমাবদ্ধতার কারণে এই option প্রয়োজন হতে পারে। `--insecure-tls` certificate verification বন্ধ করে—সাধারণ ব্যবহারে এটি ব্যবহার করবেন না।

## ১২. WAF compatibility observation

```bash
--waf-check
```

Dragon সম্ভাব্য filtering বা rate-limit response (যেমন 403, 406, 429) নথিবদ্ধ করে। এটি WAF bypass বা evasion করে না।

## ১৩. Report তৈরি

```bash
dragon scan \
  --target https://app.example.com/ \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --output dragon-report.json \
  --html dragon-report.html \
  --sarif dragon-report.sarif \
  --audit-log dragon-audit.jsonl
```

- JSON: structured report ও finding data।
- HTML: browser-এ পড়ার মতো report।
- SARIF: security tooling integration-এর জন্য structured result।
- JSONL audit: request-by-request audit record।

## ১৪. সম্পূর্ণ CLI option তালিকা

| Flag | ব্যবহার |
|---|---|
| `--target` | একটি URL |
| `--urls` | URL list file |
| `--domain` | Domain discovery seed |
| `--mode` | `xss`, `blind-xss`, `ssrf`, `blind-ssrf`, `cmdi`, `all` |
| `--allow-domain` | অনুমোদিত hostname allowlist |
| `--authorized` | অনুমোদনের স্বীকৃতি; বাধ্যতামূলক |
| `--allow-private-targets` | অনুমোদিত internal/private target |
| `--payload-xss` | XSS payload file |
| `--payload-blind-xss` | Blind XSS callback template file |
| `--payload-ssrf` | SSRF test/callback template file |
| `--payload-blind-ssrf` | Blind SSRF callback template file |
| `--payload-cmdi` | User-provided CMDI callback template |
| `--payload-file` | Common fallback payload file |
| `--oast-domain` | Interactsh server hostname |
| `--oast-token` | Protected self-hosted server-এর optional token |
| `--headers` | অতিরিক্ত request headers |
| `--test-headers` | যে header value-গুলো test হবে |
| `--forms` | Static HTML form test চালু/বন্ধ |
| `--body-template` | JSON/XML/text body template |
| `--body-content-type` | Body Content-Type |
| `--concurrency` | Worker সংখ্যা |
| `--rate-limit` | Request per second |
| `--timeout` | HTTP timeout |
| `--retries` | Network retry count |
| `--max-requests` | মোট Dragon request budget |
| `--depth` | Katana crawl depth |
| `--discovery-timeout` | Discovery subprocess timeout |
| `--katana-bin` | Katana executable path |
| `--urlfinder-bin` | URLFinder executable path |
| `--no-discovery` | Katana/URLFinder discovery বন্ধ |
| `--proxy` | HTTP(S) proxy |
| `--insecure-tls` | TLS verification বন্ধ |
| `--no-redirect` | Redirect follow বন্ধ |
| `--waf-check` | Filtering response observation |
| `--output` | JSON report path |
| `--html` | HTML report path |
| `--sarif` | SARIF report path |
| `--audit-log` | JSONL audit file path |
| `--config` | JSON config file |

## ১৫. গুরুত্বপূর্ণ ফলাফল ব্যাখ্যা

- XSS reflection মানেই JavaScript execute হয়েছে নয়। Dragon context দেখে Potential/Likely finding দেয়; Browser execution verify না করে Confirmed XSS বলে না।
- Blind XSS callback মানেই script execution প্রমাণ নয়; এটি Interactsh interaction-এর প্রমাণ।
- SSRF reflection মানেই server-side request হয়েছে নয়। Correlated OAST interaction হলে সেটি শক্তিশালী evidence, কিন্তু request path ও impact যাচাই করতে হবে।
- Blind SSRF callback event মানেই target-এর server-side network interaction হয়েছে বলে ইঙ্গিত করে; application behaviour ও impact manual validate করুন।
- Callback না পাওয়া vulnerability নেই—এমন প্রমাণ নয়। Network egress, DNS policy, protocol support এবং callback collection window ফলাফলে প্রভাব ফেলতে পারে।
