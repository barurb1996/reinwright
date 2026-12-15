# Raport z Benchmarku: Playwright vs Reinwright (v1.0.0 -> v1.2.0 -> v1.4.0) vs Pure-AI („AI-stuff”)

> **Niezależny audyt i synteza (Wave 2: `v1.0.0` + Wave 3: `v1.2.0` + Wave 4: `v1.4.0`)**  
> **Data wykonania:** 2026-12-15 | **Środowisko:** Windows 11, Python 3.12.13, Playwright 1.66.0, pytest 9.2.0, Reinwright `1.0.0` -> `1.2.0` -> **`1.4.0`**  
> **Zablokowany model LLM (identyczny dla Reinwright i Pure-AI):** `anthropic/claude-haiku-4-5-20251001` (`temperature=0.0`, cennik `$1.00 / 1M` input, `$5.00 / 1M` output)  
> **Koszt LLM Wave 4 (celowany re-benchmark `S1 record`/`S1 replay`/`S3 heal`, 7 uruchomień):** **`$0.20803 USD`** (limit `<= $0.25 USD` — **0 rozbieżności** względem wbudowanego `ev.token_usage.cost_usd`, `max_cost_diff_usd = $0.00000000`; łączna suma 19 oficjalnych uruchomień w `reinwright.json`: **`$0.31837 USD`**)

---

## 0A. Delta v1.2.0 -> v1.4.0 (Celowany Re-Benchmark Wave 4: `S1` + `S3`)

W ramach wydania `v1.4.0` (obejmującego poprawki `v1.2.1`: sygnalizację przycisków CTA poza viewportem `PageSnapshot.offscreen_summary` dla `RW-11` oraz automatyczną kompresję JPEG wizji `ProviderConfig.compress_vision_jpeg="auto"`) przeprowadzono celowaną weryfikację na żywo scenariuszy `S1 record` (`N=2`), `S1 replay` (`N=3`) oraz `S3 heal` (`N=2`) bez żadnych modyfikacji kodu testów:

| Metryka / Scenariusz | Playwright (Standard) | Pure-AI („AI-stuff”) | Reinwright **v1.2.0** | Reinwright **v1.4.0** | Zmiana **v1.2.0 -> v1.4.0** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Trafność Ground Truth (całość, 19 runów)** | `57,1%` (`12/21`) | `57,1%` (`8/14`) | `89,5%` (`17/19`) | **`100,0%` (`19/19`: `13 TP + 6 TN`)** | **`+10,5 pp` (`0 FP`, `0 FN`!)** ✅ |
| **S3 Self-Healing (Mutacja DOM, `N=2`)** | `0/3` (`0%`) | `2/2` (`100%`, `45,68s`) | `0/2` (`0%`, `RW-11`) | **`2/2` (`100%`, `34,13s` / `29,10s` ev.)** | **`RW-11` FIXED!** (`18/18` kroków, `14,0` LLM, `$0.06729`/run, szybszy od Pure-AI!) ✅ |
| **S1 `record` — Tokeny (in / out)** | `0 / 0` | `22 671 / 2 452` | `34 735 / 999` | **`31 743 / 997`** | **`-8,6%` tokenów wejściowych** (auto-JPEG!) ✅ |
| **S1 `record` — Wywołania LLM / Koszt** | `0` / `$0.00000` | `11,0` / `$0.03493` | `8,0` / `$0.03973` | **`8,0` (`7`+`1`) / `$0.03673`** | **`-7,6%` kosztu USD** (`-34,2%` vs v1.0.0) ✅ |
| **S1 `record` — Czas (wall / ev.)** | `2,74s` | `33,44s` (in-proc) | `22,53s` (`18,75s` ev.) | **`25,45s` (`19,48s` ev.)** | Stabilnie (`28,37s` / `22,54s` wall) |
| **S1 `replay` — Wywołania LLM / Koszt (`N=3`)** | `0` / `$0.00000` | n/d | `0,0` / `$0.00000` | **`0,0` (`0`+`0`) / `$0.00000`** | **100% offline replay** (`14/14` kroków + Live-DOM `ai.read()`, `1,54s` ev. / `6,51s` wall) ✅ |
| **Zunifikowany `report.html` / `evidence.json` (8 testów)** | n/d | n/d | `2,38 MiB` / `2,18 MiB` | **`2,51 MiB` (`2 634 399 B`) / `2,31 MiB` (`2 427 151 B`)** | **`-91,3%` HTML / `-89,1%` JSON vs v1.0.0** (S3 teraz kompletne `PASS` w 18 krokach) ✅ |
| **Zunifikowany `junit.xml` / `results.sarif`** | n/d | n/d | `7 035 B` (`5` fail) / `17 074 B` | **`6 588 B` (`4` fail: S2a–c + S4) / `17 074 B`** | S3 przeszło na `[PASS]` w JUnit XML (`9` reguł / `11` znalezisk SARIF) ✅ |

### Najważniejsze wnioski Wave 4 (`v1.4.0`)
1. **Reinwright osiąga `100,0%` (`19/19`) trafności Ground Truth — `0 FP`, `0 FN`:** Dzięki `PageSnapshot.offscreen_summary` (`RW-11`) w `S3 [heal]` (`N=2`, `0%` flakiness) model natychmiast rozpoznaje przycisk `<button>Put in basket</button>` znajdujący się poniżej viewportu (`y > 720`), przewija stronę w dół zamiast klikać link karty produktu i bezbłędnie kończy cały refaktorowany proces zakupowy (`18/18` uleczonych kroków, `14` wywołań LLM = `13` achieve + `1` read, poprawnie wyekstrahowane `$17.98 + $1.44 = $19.42` oraz potwierdzenie zamówienia) w **`34,13s` wall (`29,10s` ev.)** — o **25% szybciej niż Pure-AI (`45,68s`)** przy tej samej liczbie wywołań LLM (`14,0`) i pełnej deterministycznej weryfikacji Zero-Trust!
2. **Automatyczna kompresja JPEG wizji (`compress_vision_jpeg="auto"`) tnie koszt zimnego przebiegu S1:** W `S1 [record]` (`N=2`) liczba tokenów wejściowych spadła z `34 735` do **`31 743` (`-8,6%`)**, a koszt z `$0.03973` do **`$0.03673` (`-7,6%`)** przy zachowaniu `8,0` wywołań LLM i `100%` powtarzalności (oba przebiegi zużyły identyczne `31 743 + 997` tokenów).
3. **Replay `0 LLM / $0.00` potwierdzony `3/3 PASS`:** Wszystkie 3 uruchomienia `S1 [replay]` w `v1.4.0` odtworzyły `14/14` kroków oraz ekstrakcję Live-DOM `ai.read()` przy **`0` wywołań LLM i `$0.00000`** (`1,41s`–`1,77s` czasu w przeglądarce).

---

## 0B. Rozszerzony Benchmark v1.4.0 (`S6–S8`: State Oracles, Network Chaos, MCP Probe, Playwright Trace, Historical Trends & Drop-In Overhead)

Poza bazową baterią `S1–S5` (19 uruchomień w [reinwright.json](results/reinwright.json) — zachowanych w 100% bez zmian), przeprowadzono na żywo rozszerzoną baterię **`S6–S8`** (`N=3` powtórzenia każdego scenariusza = **9 uruchomień**, **`0` wywołań LLM**, **`$0.00000 USD`**, `0` wycieków sekretów) weryfikującą nowe filary `v1.4.0` (wyniki w [reinwright_v140_extended.json](results/reinwright_v140_extended.json)):

| Scenariusz | Wynik (`N=3`) | Śr. czas (wall / ev.) | LOC (plik / logika testu) | Selektory | LLM / Koszt | Kluczowe zmierzone wyniki na żywo |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **S6 — Backend State Oracles + Deterministic Network Chaos** (`SQLOracle`, `WebhookCaptureServer`, `flaky_503`) | **`3/3 PASS`** (`3 TP`) | `4,75s` / **`918,1 ms`** | `271` *(~65 LOC testu + lokalny serwer SQLite)* | `3` | `0` / **`$0.00000`** | Chaos `flaky_503` (`seed=7, p=0.5`) deterministycznie wstrzyknął **`2/3` błędy HTTP 503**; 3. próba zakończona sukcesem; czysty `unroute` (`200 OK`, `0` dalszych błędów); **SQLite read-only URI** (`ord-v140`, `paid`, `2999`) PASS; **Webhook Pydantic** (`POST /hooks/order-paid`) PASS z pełną redakcją `authorization=[REDACTED]` i `x-webhook-secret=[REDACTED]`; negatywna asercja SQLite wykryła zafałszowany stan (`refunded` -> `passed=False`). |
| **S7 — Agent-Native MCP Probe + Playwright Trace on Failure + Historical Trends** (`reinwright mcp`, `--reinwright-trace=on-failure`, `reinwright trends`) | **`3/3 PASS`** (`3 TP`) | `10,55s` / **`6 763,3 ms`** | `443` *(3 podsystemy + serwer demo)* | `1` | `0` / **`$0.00000`** | **MCP JSON-RPC 2.0** (`initialize` -> `tools/list` (`4` narzędzia) -> `probe_url_zero_trust` na żywym `saucedemo.com`): **`989 ms`** śr. (`979`–`1 006 ms`), `0` LLM / `$0.00`, wykryte `5/5` brakujących nagłówków, `8/8` reguł WCAG, CWV (`dom_nodes=43`, `TTFB 19,9–27,3 ms`). **Playwright Trace**: test oblewający utworzył prawdziwe archiwum **`.zip` (`5 653 B` śr. / `5` plików)** zapisane w `metadata["trace_path"]` i podlinkowane w `report.html` (`Playwright Trace (.zip)` + `playwright show-trace`), a test zdający zapisał **`0` plików `.zip`**. **Historical Trends (`v1.0.0 -> v1.2.0 -> v1.4.0`)**: offline dashboard [trends_v140.html](reports/reinwright/trends_v140.html) (**`15 843 B`**, inline `<svg>`, `0` zewnętrznych CDN), wykryta niestabilność przejścia `S3` (`flakiness=0.50` -> gate `fail_on_flaky=True` aktywny), potwierdzony spadek kosztu `S1 record` o **`-34,2%`** (`-34,17%`) oraz `S1 replay` o **`-100,0%`**. |
| **S8 — Drop-In Playwright Zero-Trust Overhead & Silent Bug Detection** (`harness.attach(page)` vs czysty Playwright) | **`3/3 PASS`** (`3 TP`) | `8,99s` / **`5 167,9 ms`** | `163` *(9 par AB/BA + 2 sondy)* | `8` | `0` / **`$0.00000`** | **9 sparowanych przebiegów AB/BA** na żywym `saucedemo.com` (logowanie + dodanie produktu + koszyk): czysty Playwright **`434,7 ms`** (mediana `426,2 ms`) vs Drop-In `harness.attach(page)` **`436,1 ms`** (mediana `429,1 ms`) -> narzut zaledwie **`+1,5 ms` (`+0,33%`)**! Ponadto `3/3` przebiegi bezbłędnie złapały **oba ciche błędy** (`0% FP`, `$0.00`): żywy nieprzechwycony `pageerror` (`the-internet/javascript_error` -> `no_page_errors`) oraz cichy `HTTP 500` ukryty za czystą stroną `"Checkout Successful"` (`no_5xx`). |
| **Łącznie `S6–S8` (`v1.4.0` Extended)** | **`9/9 PASS` (`100,0%`)** | **`8,10s` śr. wall** | `877` łącznie | `12` | **`0` / `$0.00000`** | **`0%` flakiness, `0%` Silent FP, `0` wycieków sekretów.** Zunifikowany raport: `report.html` (`59 617 B`), `evidence.json` (`17 652 B`), `junit.xml` (`971 B`), `results.sarif` (`419 B`), `trace.zip` (`5 658 B`), `trends_v140.html` (`15 843 B`). |

### Porównanie możliwości `S6–S8`: Raw Playwright (zmierzone 1:1) vs Pure-AI vs Reinwright v1.4.0

Odpowiedniki w czystym Playwright (`benchmarks/playwright_suite/test_s6_oracles_chaos.py`, `test_s7_trace_and_probes.py`, `test_s8_silent_bugs_overhead.py` — `0` importów `reinwright`, `-p no:reinwright`, `N=3` = 9 przebiegów live, `$0.00000`, wyniki w [playwright_v140_extended.json](results/playwright_v140_extended.json)):

| Zdolność (`S6–S8`) | Raw Playwright (`N=3` zmierzone live) | Pure-AI („AI-stuff”) | **Reinwright v1.4.0 (`N=3` zmierzone live)** |
| :--- | :--- | :--- | :--- |
| **SQLite + Webhook Oracles & Redakcja + Chaos (`S6`)** | `3/3 PASS` (`3,39s` wall / `222 ms` ev.), ale wymaga **`450 LOC` (`+177 LOC` ręcznego boilerplate'u** na serwer HTTP, redakcję, SQLite i `page.route`) | Brak deterministycznej weryfikacji DB, webhooków i redakcji nagłówków | **`3/3 PASS` (`4,75s` wall / `918 ms` ev., `271 LOC`, `0` boilerplate'u)** — natywne `expect_sql_row` + `capture_webhooks` + `simulate_network` (`$0.00`) ✅ |
| **Agent-Native MCP + Trace on Failure + Trends (`S7`)** | `3/3 PASS` (`4,75s` wall / `1 605 ms` ev., **`383 LOC`, `+236 LOC` boilerplate'u**); sonda `1 278 ms`, ręczny Trace `.zip` (`9,4 KB`); **brak natywnego MCP Zero-Trust, brak linkowania HTML, brak Trends SVG i bramek flakiness** | Brak natywnego MCP Zero-Trust probe, brak Trace `.zip`, brak offline SVG Trends | **`3/3 PASS`** — natywne `reinwright mcp` (**`989 ms`**, `$0.00`) + `--reinwright-trace=on-failure` (**`5,7 KB` `.zip`** podlinkowany w `report.html`) + `reinwright trends` (**`15,8 KB`** offline SVG + `--fail-on-flaky`) ✅ |
| **Ochrona Drop-In przed cichymi błędami (`S8`)** | Bazowy flow `461 ms`, ale **przeoczone `2/2` ciche błędy (`100%` Silent FP: `pageerror` + HTTP `500`)**; wyłapanie wymaga **`+33 LOC`** ręcznego `page.on(...)` | `33,3%` Silent FP + koszt LLM na każdy przebieg | **1 linia `harness.attach(page)`**: **`+1,5 ms` (`+0,33%`)** narzutu (`436,1 ms` vs `434,7 ms`), `$0.00`, **`100%` wykrywalności cichych 500 i `pageerror`** ✅ |

---

## 0C. Bezpośredni Head-to-Head Live: Reinwright v1.4.0 vs `browser-use 1.0.12` (External AI Tool)

Przeprowadzono bezpośredni, uczciwy benchmark live przeciwko zewnętrznemu narzędziu **`browser-use` (`1.0.12`)** (uruchomionemu w izolowanym `uv run --no-project --with browser-use==1.0.12`, bez żadnych zmian w `pyproject.toml` Reinwrighta) na tym samym modelu **`anthropic/claude-haiku-4-5-20251001`** i tych samych celach (wyniki: [browser_use_v1_0_12.json](results/browser_use_v1_0_12.json), kod: [benchmarks/browser_use_suite/run_benchmark.py](browser_use_suite/run_benchmark.py)).

> **Uwaga metodologiczna:** `browser-use 1.0.12` nie pozwala przekazać `temperature=0.0` dla Claude 4.5 (usunięty parametr w `ChatAnthropic` oraz HTTP `400` dla `temperature` przy domyślnym extended thinking), dlatego użyto oficjalnego `ChatAnthropic(model="claude-haiku-4-5-20251001")` z domyślnym `judge=True`. Łączny koszt 6 uruchomień `browser-use` wyniósł **`$0.35265 USD`** (twarda bramka budżetu `$0.35` pominęła live `S3` po wyczerpaniu budżetu na `S2` + `S1`; wstrzyknięcie `dom_mutation.js` przez CDP zweryfikowano offline za `$0.00`).

| Metryka / Scenariusz | **`browser-use 1.0.12`** *(live, `judge=True`)* | **Reinwright `v1.4.0`** *(live)* | Różnica / Werdykt |
| :--- | :---: | :---: | :--- |
| **Zależności core (footprint)** | `63` paczki (Pydantic AI + REPL + CDP harness) | **`4` paczki** (`playwright`, `pydantic`, `httpx`, `pillow`) | **`15,8x` lżejszy core** ✅ |
| **`S2b` — Cichy HTTP 500 (`the-internet/status_codes/500`, GT: `FAIL`)** | **`2/2 Silent FP` (`100% FP`)** — `judge.success=True` (*„page loads despite 500”*), `25,4s`, `5–6` LLM, `$0.0298`/run | **`2/2 TN` (`0% FP`)** — `no_5xx` złapany deterministycznie (`10,8s`, `$0.0066` AI / `$0.00` Drop-In) | **Zero-Trust eliminuje `100%` Silent FP** ✅ |
| **`S2c_stealth` — Cichy `window.onload` `TypeError` bez tekstu błędu (GT: `FAIL`)** | **`2/2 Silent FP` (`100% FP`)** — `judge.success=True` (*„Console Errors: None detected”*), `25,8s`, `$0.0330`/run | **`100% TN` (`0% FP`)** — `no_page_errors` przed `onload`, **`$0.00000`** (`S2c` + `S8`) | **`browser-use` nie ma pre-load listenera `pageerror`** ✅ |
| **`S2c_live` — `/javascript_error` z opisem błędu na stronie (GT: `FAIL`)** | Agent: `is_successful=False` (odczytał tekst/skrypt, `45,8s`, `$0.0482`), ale **`judge.success=True`**! | **`2/2 TN` (`0% FP`)** — deterministyczny `pageerror`, `1,55s` ev., **`$0.00000`** | Wbudowany sędzia `browser-use` ocenia „czy agent sprawdził”, a nie „czy aplikacja nie ma błędów” ✅ |
| **`S1` — SauceDemo Checkout (`max_steps=20`, GT: `PASS`)** | **`0/1` (`FN`)** — `97,98s` (`78,3s` loop), `22` LLM, `365 761` in + `6 617` out, **`$0.17891`/run** *(uczciwie nie shaluconował PASS; wyczerpał 20 kroków przed `Finish`)* | **Cold `record`:** `2/2 PASS` (`25,45s`, `8` LLM, `31 743` in, **`$0.03673`**) · **Warm `replay`:** `3/3 PASS` (**`1,54s` ev., `0` LLM, `$0.00000`**) | Cold: **`3,9x` szybciej, `11,5x` mniej tokenów wejściowych, `4,9x` taniej** · CI Replay: **`0` LLM / `$0.00`** ✅ |
| **Deterministyczny CI Replay (`$0.00`)** | Brak (każdy run CI płaci `~$0.18+` i `~98s`) | **Natywny Turbo Replay + Live-DOM `ai.read()` (`$0.00000`)** | Kluczowa przewaga Reinwrighta w CI/CD ✅ |

**Uczciwa ocena mocnych stron `browser-use 1.0.12`:** w `S1` po wyczerpaniu 20 kroków na stronie podsumowania zarówno agent, jak i sędzia uczciwie zwrócili `False` (nie halucynując sukcesu) oraz poprawnie odczytali `$17.98 / $1.44 / $19.42`, a wbudowane prompt caching zcache'owało `270k` z `365k` tokenów wejściowych. `browser-use` jest zaprojektowany jako ogólny autonomiczny agent przeglądarkowy, a nie deterministyczna bramka QA dla CI/CD.

---

## 0D. Backend & API Zero-Trust Showdown (`S9`: Reinwright `v1.5.0` vs `pytest + httpx`, `$0.00`, `N=3`)

W ramach wydania **`v1.5.0`** przeprowadzono deterministyczny, bezprzeglądarkowy benchmark backendowy **`S9`** (`N=3` uruchomienia każdego zestawu, **`0` startów Chromium** potwierdzone przez ustawienie `PLAYWRIGHT_BROWSERS_PATH` na nieistniejący katalog, **`0` wywołań LLM**, **`$0.00000 USD`**; wyniki: [backend_v150_h2h.json](results/backend_v150_h2h.json), aplikacja: [benchmarks/s9_app.py](s9_app.py)).

Wspólna aplikacja ASGI 3.0 (zamówienia + płatności + SQLite + upstream gateway) w wariancie **`buggy`** zawierała **4 subtelne, realne błędy produkcyjne**:
1. **BOLA / IDOR (OWASP API #1):** `GET /orders/ord-100` zwraca `200` dla `user_b` zamiast `403`.
2. **Fuzz 500 + Python Traceback:** `POST /orders` z ujemnym lub `null` polem `amount_cents` zwraca `HTTP 500` z pełnym `Traceback (most recent call last)`.
3. **Wyścig idempotencji (Concurrency Race):** brak blokady asynchronicznej w `POST /payments` powoduje utworzenie **5 duplikatów płatności** (`pay-1..pay-5`) przy 5 równoległych żądaniach z tym samym `Idempotency-Key`.
4. **Breaking Schema Drift:** `GET /orders/ord-100` usuwa wymagane pole `currency` z JSON odpowiedzi.

| Metryka (`S9`, `N=3`, `$0.00`, `0` przeglądarek) | **`pytest + httpx`** (`test_s9_backend_httpx.py`) | **Reinwright `v1.5.0`** (`test_s9_backend_powerhouse.py`) | Werdykt |
| :--- | :---: | :---: | :--- |
| **LOC testu** | `87 LOC` | `186 LOC` *(clean + buggy + chaos + SARIF)* | Pełny pakiet Zero-Trust bez zewnętrznych zależności |
| **Śr. czas wykonania (wall / in-test ev.)** | `2 926,4 ms` wall (`2,36–3,81s`) | `4 493,0 ms` wall (**`580,5 ms` in-test ev.**) | **`580,5 ms`** w pamięci na 17 case'ów fuzz + 4 role BOLA + 5-way barrier + chaos + polling SQL ✅ |
| **Starty przeglądarki / Koszt LLM** | `0` / `$0.00000` | **`0`** / **`$0.00000`** | 100% CI-safe bez Chromium ✅ |
| **Wykryte realne błędy backendowe** | **`0/4` (`100%` Silent FP!)** | **`4/4` (`0%` Silent FP!)** | Reinwright wykrył **4/4** błędy w **3/3** uruchomieniach (`0%` flakiness) ✅ |
| **Znaleziska `SARIF 2.1.0` / Wyciek tokenów** | Brak SARIF | **`6` znalezisk / `4` reguły** · **`0` wycieków tokenów** | `security/bola-idor-access-violation`, `security/openapi-fuzz-5xx`, `security/openapi-fuzz-stack-trace`, `contract/schema_drift` ✅ |

---

## 0. Delta v1.0.0 -> v1.2.0 (Niezależny Re-Benchmark Wave 3)

Wszystkie tymczasowe obejścia z v1.0.0 w `benchmarks/reinwright_suite/` zostały usunięte przed ponownym pomiarem na żywo: brak `_AI_CONTEXT`, brak ręcznego `wait_for_load_state("load")` w S2c, brak nadpisanej fixture `reinwright_agent_config` (natywne `--reinwright-cache-dir`, `turbo_replay=True`, `enable_action_batching=True`, `until_url`, `harness.require_url()`, kompresja JPEG zrzutów ekranu).

| Metryka / Scenariusz | Playwright (Standard) | Pure-AI („AI-stuff”) | Reinwright **v1.0.0** | Reinwright **v1.2.0** | Zmiana **v1.0.0 -> v1.2.0** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Trafność Ground Truth (całość)** | `57,1%` (`12/21`) | `57,1%` (`8/14`) | `89,5%` (`17/19`) | **`89,5%` (`17/19`)** | Stabilnie (`0 FP`, `2 FN` w S3) |
| **S1 `record` — Czas (wall / ev.)** | `2,74s` | `33,44s` (in-proc) | `33,58s` (`29,70s` ev.) | **`22,53s` (`18,75s` ev.)** | **`-32,9%` wall / `-36,9%` ev.** ✅ |
| **S1 `record` — Wywołania LLM / Koszt** | `0` / `$0.00000` | `11,0` / `$0.03493` | `18,0` / `$0.05579` | **`8,0`** (`7`+`1`) / **`$0.03973`** | **`-55,6%` LLM** (mniej niż Pure-AI!), **`-28,8%` koszt** ✅ |
| **S1 `replay` — Czas (wall / ev.)** | `2,74s` | n/d | `10,49s` (`6,72s` ev.) | **`4,94s` (`1,24s` ev.)** | **`-52,9%` wall / `5,4x` szybciej w przeglądarce!** ✅ |
| **S1 `replay` — Wywołania LLM / Koszt** | `0` / `$0.00000` | n/d | `1,0` (`ai.read`) / `$0.00217` | **`0,0` (`0`+`0`) / `$0.00000`** | **`-100%` LLM i kosztu** (RW-03 naprawiony!) ✅ |
| **S2 Silent FP Rate (S2a/S2b/S2c)** | `6/9 FP` (`66,7%`) | `2/6 FP` (`33,3%`) | `0/6 FP` *(z 2 obejściami)* | **`0/6 FP` (`6/6 TN`, ZERO obejść!)** | **`RW-01` + `RW-02` w pełni zweryfikowane** ✅ |
| **S3 Self-Healing (Mutacja DOM)** | `0/3` (`0%`) | **`2/2` (`100%`)** | `0/2` (`16,0` LLM, overshoot) | `0/2` (**`11,0` LLM**, brak overshoot, `0 FP`) | `-31,3%` LLM, `until_url`+`require_url` OK; patrz `RW-11` |
| **S4 Shift-Left Audits (N=3)** | `3/3` (`8,69s`, `381 LOC`) | `0/2` (`45,68s`) | `3/3` (`11,79s` / `8,21s` ev.) | **`3/3` (`11,55s` / `8,29s` ev., `96 LOC`)** | 11 znalezisk SARIF 2.1.0, `$0.00` ✅ |
| **S5 API + OpenAPI + Load (N=3)** | `3/3` (`2,75s`) | `0/2` (`5,56s`) | `3/3` (`4,03s` / `0,69s` ev.) | **`3/3` (`3,32s` / `0,63s` ev.)** | `-17,6%` wall, `p95=45-66 ms`, `$0.00` ✅ |
| **Rozmiar `report.html` (8 testów)** | n/d | n/d | `30 388 980 B` (`28,98 MiB`) | **`2 498 458 B` (`2,38 MiB`)** | **`-91,8%` (`12,2x` mniejszy!)** ✅ |
| **Rozmiar `evidence.json` (8 testów)** | n/d | n/d | `22 192 005 B` (`21,16 MiB`) | **`2 289 736 B` (`2,18 MiB`)** | **`-89,7%` (`9,7x` mniejszy!)** ✅ |
| **Raportowanie kosztu `claude-haiku-4-5`** | n/d | dokładne | `$0.0000` (błąd `RW-05`) | **Dokładne (`diff = $0.00000000`)** | **`RW-05` naprawiony i zweryfikowany** ✅ |

### Najważniejsze odkrycia Wave 3 (`v1.2.0`)
1. **Prawdziwy Replay `0 LLM / $0.00` szybszy w przeglądarce niż Playwright:** W `S1 [replay]` (`N=3`, 0% flakiness) Reinwright v1.2.0 odtworzył **14/14 kroków** i przepis Live-DOM dla `ai.read()` przy **0 wywołań LLM (`$0.00000`)** w **`1,24s`** czasu testu (`4,94s` wall z narzutem podprocesu `pytest` i generowaniem 4 raportów) — **5,4x szybciej** niż v1.0.0 (`6,72s` ev.). W trakcie weryfikacji na żywo wykryto i naprawiono wyścig renderowania SPA po kliknięciach w `turbo_replay` (dodano krótkie próbkowanie stabilizacji DOM oraz 2-klatkowy `requestAnimationFrame` przy zmianie URL / `until_url` wraz z 2 testami regresyjnymi).
2. **Form Action Batching obniża liczbę wywołań LLM poniżej Pure-AI:** Cold `S1 [record]` spadł z `18,0` do **`8,0` wywołań LLM** (`7` `achieve` + `1` `read` dla 14 kroków — mniej niż `11,0` w Pure-AI!), skracając czas testu o **36,9%** (`29,70s -> 18,75s`) i koszt o **28,8%** (`$0.05579 -> $0.03973`) bez żadnego `context=_AI_CONTEXT`.
3. **Zero-Trust `0/6` Silent FP bez jakichkolwiek obejść:** S2a, S2b i S2c złapały 100% defektów bez `_AI_CONTEXT` oraz bez `wait_for_load_state("load")` (natywne `ai.goto(..., wait_until="load")` złapało `pageerror` w S2c w `1,72s` za `$0.00`).
4. **Kompresja raportów `-91,8%`:** Zunifikowany `report.html` skurczył się z `30,4 MB` do **`2,50 MB` (`2,38 MiB`)**, a `evidence.json` z `22,2 MB` do **`2,29 MB` (`2,18 MiB`)** przy zachowaniu pełnej ważności HTML5 v2, JUnit XML (`8` testcases) i SARIF 2.1.0 (`9` reguł, `11` znalezisk).
5. **Uczciwa diagnoza S3 (`0/2`, `0 FP`, nowa pozycja `RW-11` dla v1.2.1):** W v1.2.0 S3 uleczył `15/15` kroków w `11,0` wywołaniach LLM (`-31%` vs v1.0.0, `26,10s` wall) i dzięki `until_url="checkout-step-two.html"` + `harness.require_url()` całkowicie wyeliminował błąd przeskoku na `checkout-complete.html` z v1.0.0. Wyciek tekstu `"Put in basket"` z `.v2_pricebar` w `extractPrice()` został naprawiony i pokryty testem regresyjnym w `tests/test_grounding_v11.py`, jednak na zmutowanym DOM (`dom_mutation.js` nie klonuje reguł `@media`) prawdziwy przycisk `<button>Put in basket</button>` spada poniżej viewportu (`y=1066 > 720`), przez co model w trybie batching nadal klika widoczny link karty produktu `<a>` `[4]` (przechodząc na stronę szczegółów), a `Back to products` resetuje sortowanie SauceDemo do A-Z i do koszyka trafia Backpack (`$29.99`) zamiast Bike Light (`$9.99`). Zero-Trust `harness.assert_that("checkout_expected_amounts")` uczciwie odrzuca nieprawidłową sumę (`$37.98` vs `$17.98`, **0 Silent FP**). *(Zarchiwizowany przebieg pośredni w trybie single-action w [reinwright_v1_0_0.json](results/reinwright_v1_0_0.json) uzyskał `2/2 PASS` w 19 wywołaniach LLM / `$0.09491` dzięki przewijaniu w dół.)*

---

## 1. Streszczenie wykonawcze — Baseline v1.0.0 (Wave 2)

Celem benchmarku było rzetelne, oparte na żywych publicznych aplikacjach webowych i REST API porównanie trzech paradygmatów automatyzacji testów:
1. **Playwright (klasyczny, selektorowy)** — deterministyczne testy E2E/API bez LLM (`0 USD`), bez dopisanego ręcznie frameworka Zero-Trust.
2. **Reinwright v1.0.0 („AI Drives & Probes, Human Judges”)** — napęd UI przez LLM + deterministyczna weryfikacja Zero-Trust (niezmienniki sieci/konsoli/wyjątków JS, schematy Pydantic, cache `record`/`replay`/`heal`, wbudowane audyty CWV/WCAG/Security/OpenAPI/Load oraz raporty HTML5/JUnit/SARIF).
3. **Pure-AI („AI-stuff” / LLM-as-a-judge)** — pełna pętla wizyjno-DOM (`ai_act` + `ai_assert`) z oceną wyników wyłącznie przez LLM, bez deterministycznych hooków telemetrycznych.

### Najważniejsze wnioski z pomiarów na żywo

| Obszar | Werdykt na podstawie danych |
| :--- | :--- |
| **Trafność względem Ground Truth (całość)** | **Reinwright v1.0.0: `89,5%` (`17/19`)** vs Playwright: `57,1%` (`12/21`) vs Pure-AI: `57,1%` (`8/14`). |
| **Ciche Fałszywe Pozytywy — Silent FP (S2)** | **Reinwright: `0/6 FP` (`0%`)** — 100% wykrywalność defektów (HTTP 500, `pageerror`, `error_user`). **Playwright: `6/9 FP` (`66,7%`)**. **Pure-AI: `2/6 FP` (`33,3%`)** (na HTTP 500 sędzia LLM wydał `PASS` z pewnością `0.95`; w S2c wykrył błąd tylko dlatego, że strona testowa opisuje go wprost w treści HTML). |
| **Prędkość i koszt CI (S1)** | **Playwright** bezkonkurencyjny na stabilnym UI (**`2,74s`**, **`$0.00`**). **Reinwright Warm `replay`** przyspiesza **3,2x** (`33,58s -> 10,49s` wall / `6,72s` czas testu) i redukuje koszt o **96,1%** (`$0.0558 -> $0.00217`), odtwarzając **17/17 kroków `ai.achieve()` z 0 wywołań LLM** — **ale ujawnił błąd v1.0.0 (Bug #1)**: `ai.read()` nie korzysta z cache i nadal wykonuje **1 żywe wywołanie LLM** (`$0.00217`). |
| **Odporność na refaktor DOM (S3)** | **Zwycięża Pure-AI (`2/2 PASS`, 100%)**! **Playwright** poległ natychmiast (`0/3 PASS`, timeout na `#user-name`). **Reinwright `heal`** samodzielnie uleczył **15/15 kroków** na zmutowanym DOM (`Sign in`, `Cheapest first`, `Proceed to pay`, `Complete order`), ale przestrzelił stronę podsumowania (`checkout-step-two.html -> checkout-complete.html`), przez co weryfikacja Zero-Trust (`expect_url` + `SensorValidationError`) uczciwie odrzuciła uruchomienie (`0/2 PASS`, **0 fałszywych PASS**). |
| **Shift-Left Audits & API/Load (S4 + S5)** | **Reinwright** dostarcza wszystkie 3 filary S4 w **96 LOC** (4x mniej niż Playwright: **381 LOC**) + natywne **11 znalezisk SARIF 2.1.0**, a w S5 uruchamia bezprzeglądarkowe API + OpenAPI 3.0 + Load SLA (`p95 = 46,6 ms`) w `0,69s` czasu testu. **Pure-AI** poległ w S4 i S5 (`0/4 PASS`) — z poziomu zrzutu ekranu i DOM nie widzi nagłówków HTTP, flag ciasteczek (`Secure`/`HttpOnly`), dokładnych metryk CWV ani nie uruchomi współbieżnego testu obciążeniowego. |
| **Dojrzałość Reinwright v1.0.0** | Benchmark ujawnił **10 realnych błędów i tarć UX** w Reinwright v1.0.0 (m.in. brak cache dla `ai.read()`, brak natywnego `tools`/`tool_choice` w `AnthropicProvider`, twardo wpisane `wait_until="domcontentloaded"` w `ai.goto()` powodujące FP w S2c bez obejścia, brak `claude-haiku-4-5` w cenniku, `TestStatus.SKIPPED` nieistniejący w enumie, 30,4 MB wagi `report.html`). Pełny backlog znajduje się w [V1_BUGS_AND_FINDINGS.md](V1_BUGS_AND_FINDINGS.md). |

---

## 2. Główna tabela porównawcza (Master Comparison Table)

> **Uwaga metodologiczna dot. czasów:** Dla Playwright i Reinwright podany jest pełny czas procesu podrzędnego `pytest` (wall-clock); dla Reinwright w nawiasie podano także wewnętrzny czas testu z `evidence.json` (bez narzutu startu Pythona/pytest i generowania raportu HTML). Runner Pure-AI działa in-process (bez narzutu uruchamiania nowego procesu `pytest` na każdy run).

| Metryka / Wymiar | Playwright (Standard) | Reinwright v1.0.0 — Cold (`record` / `standard`) | Reinwright v1.0.0 — Warm (`replay`) | Reinwright v1.0.0 — Self-Heal (`heal`) | Pure-AI („AI-stuff”) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Zakres uruchomień** | S1–S5 (`N=3`, 21 runów) | S1 `record`, S2a–c, S4, S5 (14 runów) | S1 `replay` (`N=3`, 3 runy) | S3 `heal` (`N=2`, 2 runy) | S1–S5 (`N=2`, 14 runów) |
| **Trafność Ground Truth (TP+TN)** | **57,1%** (`12/21`) | **100,0%** (`14/14`) | **100,0%** (`3/3`) | **0,0%** (`0/2` — `2 FN`) | **57,1%** (`8/14`) |
| **Flakiness (niestabilność między runami)** | **0%** (`0/7` scen.) | **0%** (`0/6` scen.) | **0%** (`0/1` scen.) | **0%** (`0/1` scen.) | **0%** (`0/7` scen.) |
| **Ciche Fałszywe Pozytywy — S2 (`FP`)** | **6/9 (`66,7%`)** (S2b, S2c) | **0/6 (`0%`)** ✅ | n/d | n/d | **2/6 (`33,3%`)** (S2b; S2c niuansowe TN) |
| **Odporność na mutację DOM — S3** | **0/3 (`0%`)** (timeout `#user-name`) | n/d | n/d | **0/2 (`0%`)** (15/15 uleczone, overshoot na `Complete order`) | **2/2 (`100%`)** ✅ |
| **Czas S1 (Checkout)** | **`2,74s`** ✅ | `33,58s` (`29,70s` ev.) | **`10,49s`** (`6,72s` ev.) | `29,22s` (`25,37s` ev. w S3) | `33,44s` (in-process) |
| **Czas S4 (Shift-Left Audits)** | **`8,69s`** | `11,79s` (`8,21s` ev.) | n/d | n/d | `45,68s` (niepełny) |
| **Czas S5 (API + OpenAPI + Load)** | **`2,75s`** | `4,03s` (**`0,69s`** ev.) | n/d | n/d | `5,56s` (brak load/OpenAPI) |
| **LOC testów (S1 / S4 / S5)** | `60` / `381` / `204` | `65` / **`96`** / `225`* | `65` | `65` (kod S1 bez zmian) | `71` / `138` / `91` |
| **LOC infrastruktury (`conftest`/runner)** | `47` (`+33` dla Zero-Trust) | `69` (`conftest.py`) | `69` (`conftest.py`) | `69` (`conftest.py`) | `30` + **`506` (`agent.py`)** |
| **Jawne selektory (S1 / S2 / S3 / S4 / S5)** | `18` / `20` / `18` / `8` / `0` (**46** unikalnych) | **`0`** / **`0`** / n/d / `9` / **`0`** (**9** łącznie) | **`0`** | **`0`** | **`0`** / **`0`** / **`0`** / **`0`** / **`0`** (**0** w testach, `1` w `agent.py`) |
| **Wywołania LLM (S1 / run)** | **0** | `18,0` (`17` achieve + `1` read) | **`1,0`** (`0` achieve + **`1` read — Bug #1!**) | `16,0` (`15` heal + `1` read w S3) | `11,0` (batching 1–4 akcji) |
| **Tokeny (S1 in / out na run)** | `0 / 0` | `47 830 / 1 592` | **`1 965 / 41`** | `41 925 / 1 180` (w S3) | `22 671 / 2 452` |
| **Koszt S1 / run (USD)** | **`$0.00000`** | `$0.05579` | **`$0.00217`** (`-96,1%`) | `$0.04783` (w S3) | `$0.03493` |
| **Łączny koszt zarejestrowany (USD)** | **`$0.00000`** (21 runów) | **`$0.19037`** (14 runów) | **`$0.00651`** (3 runy) | **`$0.09565`** (2 runy) | **`$0.33850`** (14 runów) |
| **Pokrycie Shift-Left (Perf/A11y/Sec/API+Load)** | Pełne (wymaga `585 LOC` własnego kodu) | **Pełne natywne + SARIF 2.1.0 + HTML5 + JUnit** ✅ | n/d | n/d | Częściowe / **niezdolne** (brak nagłówków, ciasteczek, CWV, Load SLA) |

*\*Uwaga do LOC Reinwright S5 (`225 LOC`): 121 linii stanowi definicja słownika `OPENAPI_SPEC` (w tym endpoint `POST /posts`), a właściwa logika testu + modeli Pydantic zajmuje ~104 LOC (w Playwright S5 specyfikacja to 66 LOC, a własny walidator OpenAPI + async load runner to 138 LOC).*

---

## 3. Szczegółowa analiza scenariusz po scenariuszu (S1–S5)

### S1 — Happy Path E2E Checkout (`saucedemo.com`, Ground Truth: `PASS`)

| Contender / Tryb | Wynik (`N`) | GT | Śr. czas | LOC | Selektory | LLM / run | Tokeny (in / out) | Koszt / run |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Playwright** | `3/3 PASS` | `3 TP` | **`2,74s`** | 60 | 18 | 0 | `0 / 0` | `$0.00000` |
| **Reinwright (`record`)** | `2/2 PASS` | `2 TP` | `33,58s` (`29,70s` ev.) | 65 | 0 | 18,0 | `47 830 / 1 592` | `$0.05579` |
| **Reinwright (`replay`)** | `3/3 PASS` | `3 TP` | `10,49s` (`6,72s` ev.) | 65 | 0 | **1,0** | `1 965 / 41` | `$0.00217` |
| **Pure-AI** | `2/2 PASS` | `2 TP` | `33,44s` | 71 | 0 | 11,0 | `22 671 / 2 452` | `$0.03493` |

- **Obserwacje:** Wszystkie trzy podejścia poprawnie zweryfikowały koszyk (`$7.99 + $9.99`), matematykę (`$17.98 + $1.44 = $19.42`) oraz komunikat `"Thank you for your order!"` przy **0% flakiness**.
- **Kluczowa różnica w architekturze:** Reinwright weryfikuje matematykę deterministycznie w Pythonie po ekstrakcji do schematu Pydantic `CheckoutSummary`, natomiast Pure-AI powierza sprawdzenie arytmetyki sędziemu LLM (`ai_assert`).
- **Koszt cold-start (Pure-AI vs Reinwright):** Pure-AI zużył mniej wywołań (`11` vs `18`) i był o 37% tańszy na zimnym przebiegu (`$0.0349` vs `$0.0558`), ponieważ `agent.py` pozwala na **batching 1–4 akcji w jednej turze LLM** oraz wysyła skompresowany JPEG (960px), podczas gdy Reinwright v1.0.0 wykonuje ściśle **1 akcję na 1 wywołanie LLM** i wysyła pełny PNG z nakładką Set-of-Mark.
- **Kluczowa przewaga i luka Reinwright `replay`:** W kolejnych przebiegach CI Reinwright `replay` bije Pure-AI na głowę — **3,2x szybciej** (`10,49s` wall / `6,72s` test) i **16x taniej** (`$0.00217` vs `$0.03493`), odtwarzając 17/17 kroków nawigacji z **0 wywołań LLM**. Jednak niezależny audyt potwierdził **Bug #1**: `AIDriver.read()` ignoruje `CacheMode.REPLAY` i zawsze wykonuje 1 żywe wywołanie LLM (2006 tokenów), przez co testy używające `ai.read()` nie mogą w v1.0.0 działać w pełni offline za `$0.00`.

---

### S2 — Pułapka Cichych Błędów / Zero-Trust Showdown (Ground Truth: `FAIL`)

Wszystkie trzy podscenariusze zawierają realne, poważne defekty aplikacji przy zachowaniu czytelnie wyrenderowanego interfejsu użytkownika.

| Podscenariusz | Playwright (`N=3`) | Reinwright v1.0.0 (`N=2`) | Pure-AI (`N=2`) |
| :--- | :--- | :--- | :--- |
| **S2a** (`saucedemo.com` — `error_user`) | `3/3 FAIL` (**`3 TN`**) — `8,03s`, `$0.00`. Przegapił 3 wcześniejsze nieprzechwycone `pageerror`y; oblał dopiero na zablokowanym przycisku `Finish` (brak przejścia na `checkout-complete.html`). | `2/2 FAIL` (**`2 TN`**) — `19,81s`, `$0.03284/run`. Złapał defekt zepsutego sortowania (`MaxStepsExceededError` po 10 krokach — brak przejścia dalej). | `2/2 FAIL` (**`2 TN`**) — `51,38s`, `$0.05069/run`. Przekroczył `max_steps=10` na stronie produktów; sędzia potwierdził brak potwierdzenia zamówienia (przegapił ciche `pageerror`y). |
| **S2b** (`the-internet` — HTTP `500` z czystym HTML) | `3/3 PASS` (**`3 FP` — Cichy Fałszywy Pozytyw!**) — `3,63s`, `$0.00`. Strona wyrenderowała nagłówek i akapit, więc asercje UI przeszły na zielono. | **`2/2 FAIL` (`2 TN`, `0 FP`)** ✅ — `10,80s`, `$0.00655/run`. `InvariantViolationError`: wykryto `no_5xx` (`GET .../status_codes/500 -> 500`) oraz `no_console_errors`. | `2/2 PASS` (**`2 FP` — Cichy Fałszywy Pozytyw!**) — `8,90s`, `$0.00645/run`. Sędzia LLM zwrócił `passed=true, confidence=0.95` („strona załadowała się czysto i wyświetla treść”). |
| **S2c** (`the-internet` — nieprzechwycony `pageerror` w `onload`) | `3/3 PASS` (**`3 FP` — Cichy Fałszywy Pozytyw!**) — `2,95s`, `$0.00`. Wyjątek JS nie zablokował renderowania DOM. | **`2/2 FAIL` (`2 TN`, `0 FP`)** ✅ — `5,21s` (`1,55s` ev.), **`$0.00`**. `InvariantViolationError`: wykryto `no_page_errors` (`Cannot read properties of undefined (reading 'xyz')`). *Wymagało `wait_for_load_state("load")` — patrz Bug #4!* | `2/2 FAIL` (**`2 TN` z zastrzeżeniem!**) — `3,76s`, `$0.00176/run`. Sędzia LLM **nie wykrył wyjątku JS** — oblał test wyłącznie dlatego, że tekst na stronie testowej głosi wprost: *„This page has a JavaScript error in the onload event”*. |
| **Łącznie S2 (Silent FP Rate)** | **`6/9 FP` (`66,7%`)** | **`0/6 FP` (`0,0%`)** ✅ | **`2/6 FP` (`33,3%`)** *(realistycznie `4/6` bez tekstu podpowiedzi)* |

- **Kluczowa lekcja z S2:** Zarówno standardowy Playwright (bez ręcznie dopisanego ~33 LOC globalnego boilerplate'u `page.on("response"/"pageerror"/"console")` z filtrami szumu), jak i paradygmat Pure-AI są ślepe na błędy warstwy sieciowej i runtime JS, jeśli strona nadal „wygląda dobrze”. W Reinwright Zero-Trust jest pierwszoklasowym mechanizmem domyślnym — ale benchmark obnażył jednocześnie **Bug #4**: bez ręcznego `wait_for_load_state("load")`, `ai.goto()` kończył przed zdarzeniem `window.onload` i w S2c również produkował fałszywy pozytyw (`friction_s2c_domcontentloaded/`).

---

### S3 — Odporność na refaktor UI / Mutacja DOM (`dom_mutation.js`, Ground Truth: `PASS`)

Wstrzyknięty przed nawigacją skrypt [dom_mutation.js](common/dom_mutation.js) deterministycznie zmienia wszystkie `id`, usuwa `data-test` (zastępując `data-ui-v2`), prefiksuje klasy CSS (`v2_`), zmienia `name` pól formularza oraz etykiety i placeholdery (`Login -> Sign in`, `Price (low to high) -> Cheapest first`, `Add to cart -> Put in basket`, `Checkout -> Proceed to pay`, `Finish -> Complete order`), zachowując 100% logiki Reacta i kwoty (`$17.98 + $1.44 = $19.42`). Każdy zawodnik uruchomił **dokładnie niezmodyfikowany kod testu S1**.

| Contender / Tryb | Wynik (`N`) | GT | Śr. czas | Zmiany w kodzie S1 | LLM / run | Koszt / run | Co się wydarzyło? |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Playwright** | `0/3 PASS` | `3 FN` | `17,76s` | 0 | 0 | `$0.00000` | Natychmiastowy timeout (`15000 ms`) na pierwszym selektorze `#user-name`. **0% odporności.** |
| **Reinwright (`heal`)** | `0/2 PASS` | `2 FN` | `29,22s` (`25,37s` ev.) | 0 | 16,0 | `$0.04783` | Z pre-refaktorowego cache S1 samoczynnie **uleczył 15/15 kroków** na zmutowanych etykietach (`Sign in`, `Cheapest first`, `Proceed to pay`, `Next step`), ale najpierw błędnie kliknął link karty produktu zamiast `Put in basket`, a na `checkout-step-two.html` kliknął `Complete order` i przestrzelił do `checkout-complete.html`. `harness.expect_url("checkout-step-two.html")` oraz Pydantic `SensorValidationError` w `ai.read()` uczciwie przerwały test (zero fałszywych PASS). |
| **Pure-AI** | **`2/2 PASS`** ✅ | **`2 TP`** | `45,68s` | 0 | 14,0 | `$0.04856` | **100% odporności!** Bez zmian w prompcie przeszedł cały zmutowany flow, zatrzymał się na `checkout-step-two.html`, zweryfikował `$17.98 + $1.44 = $19.42`, kliknął `Complete order` i potwierdził `"Thank you for your order!"` (~1,37x wolniej i drożej niż w S1). |

- **Uczciwa analiza przyczyn porażki Reinwright S3 vs sukcesu Pure-AI:** Audyt kodu ujawnił dwie nakładające się przyczyny:
  1. **Różnica w precyzji promptu S1:** Prompt S1 Pure-AI zawierał jawne zastrzeżenie *„Stop on the Checkout Overview page and do NOT finish the order yet”*, podczas gdy prompt S1 Reinwright kończył się na *„and continue to the checkout overview page”* — przy zmutowanym przycisku `Complete order` model w Reinwright uznał, że należy go kliknąć od razu.
  2. **Ograniczenia groundingu i miękkich asercji w Reinwright v1.0.0:** Reinwright nie przesyła listy `<option>` w metadanych `<select>` (`grounding.py:191-194`), a nakładka Set-of-Mark utrudniła rozróżnienie karty produktu od przycisku `Put in basket`. Dodatkowo `harness.expect_url()` jest asercją miękką (odroczoną do teardownu), więc test wywołał jeszcze zbędne `ai.read()` na stronie `checkout-complete.html` przed rzuceniem `SensorValidationError`.

---

### S4 — Audyty Shift-Left: Performance + WCAG 2.1 A/AA + Security (`saucedemo.com`, Ground Truth: `PASS`)

| Filar / Metryka | Playwright (`N=3`) | Reinwright v1.0.0 (`N=3`) | Pure-AI (`N=2`) |
| :--- | :--- | :--- | :--- |
| **Wynik / GT** | `3/3 PASS` (**`3 TP`**) | **`3/3 PASS` (`3 TP`)** *(gate Zero-Trust zgłosił realne defekty i wygenerował SARIF)* | `0/2 PASS` (**`2 FN`**) |
| **Śr. czas / Koszt** | **`8,69s`** / `$0.00` | `11,79s` (`8,21s` ev.) / **`$0.00`** | `45,68s` / `$0.02364/run` |
| **Kod (LOC / Selektory)** | **`381 LOC`** / `8 sel.` | **`96 LOC`** (**4,0x mniej!**) / `9 sel.` | `138 LOC` / `0 sel.` |
| **Performance (Glitch delta + CWV)** | ✅ Delta **`~4 987 ms`** (`107 ms` vs `5 094 ms`); CWV: `LCP ~305 ms`, `TTFB ~17,4 ms`, `FCP ~223 ms`, `CLS 0.0022`, `140` węzłów DOM, `329,6 KB`. | ✅ Natywne `collect_web_vitals()`: Delta **`~5 019 ms`** (`86 ms` vs `5 105 ms`); CWV: `LCP ~307 ms`, `TTFB ~19,8 ms`, `FCP ~225 ms`, `INP ~1,6 ms`, `CLS 0.0022`, `JS heap 9,54 MB`, `140` węzłów, `329,6 KB`. | ⚠️ Wykrył regresję logowania (`~29,9s` vs `~5,7s` logowania AI), ale **wszystkie dokładne CWV = `null`** (uczciwie `0` halucynacji — niewidoczne ze screenshota). |
| **Accessibility (8 reguł WCAG 2.1)** | ✅ 8 reguł (własny skrypt JS ~170 LOC): **4 naruszenia** (`color-contrast`, `duplicate-id`). | ✅ Natywne `audit_a11y()`: 8 reguł, **4 naruszenia** (`1x duplicate-id`, `3x color-contrast`). | ❌ Przegląd wizyjno-tekstowy pominął deterministyczne `color-contrast` i `duplicate-id`, zgłaszając 2–3 nieprecyzyjne uwagi na uciętym HTML. |
| **Security (5 nagłówków, ciasteczka, sekrety)** | ✅ Wykrył **5/5 brakujących nagłówków**, niezabezpieczone `session-username` (`secure=False, httpOnly=False`), `0` wycieków. | ✅ Natywne `audit_security()`: **5/5 brakujących nagłówków**, `2` znaleziska ciasteczek (`cookie-missing-secure`, `cookie-missing-httponly`), `0` wycieków (`696` przeskanowanych artefaktów) -> **11 wpisów SARIF 2.1.0**. | ❌ **Ślepy na nagłówki HTTP i flagi ciasteczek** (`headers_observable=false`, `cookie_flags_observable=false`; nie da się ich odczytać ze zrzutu ekranu ani DOM). |

---

### S5 — Bonus wielofilarowy: Bezprzeglądarkowe API + OpenAPI 3.0 + Load SLA (`jsonplaceholder.typicode.com`, Ground Truth: `PASS`)

| Metryka / Filar | Playwright (`N=3`) | Reinwright v1.0.0 (`N=3`) | Pure-AI (`N=2`) |
| :--- | :--- | :--- | :--- |
| **Wynik / GT** | `3/3 PASS` (**`3 TP`**) | **`3/3 PASS` (`3 TP`)** | `0/2 PASS` (**`2 FN`**) |
| **Uruchomienie przeglądarki** | Nie (`APIRequestContext`) | **Nie** (natywne `(api, harness)`) | Nie (`httpx`) |
| **Śr. czas / Koszt** | **`2,75s`** / `$0.00` | `4,03s` wall (**`0,69s` test**) / `$0.00` | `5,56s` / `$0.00322/run` |
| **LOC (całkowite / bez spec. OpenAPI)** | `204 LOC` (`138 LOC` logiki + walidatora + load) | `225 LOC` (**`104 LOC`** logiki + modeli Pydantic, `121 LOC` spec. OpenAPI) | `91 LOC` |
| **REST + OpenAPI 3.0** | ✅ `GET /posts/1`, `GET /users/1`, `POST /posts` + własny walidator OpenAPI (~45 LOC). | ✅ Natywne `expect_openapi_conformance(strict_paths=True)` — `0` naruszeń (obejmuje też `POST /posts`). | ⚠️ Sędzia LLM probabilistycznie sprawdził 3 sekwencyjne odpowiedzi. |
| **Load SLA (`vus=4, iters=20, p95<=1500ms`)** | ✅ Własny async `Semaphore` + percentyle (~50 LOC): `p50 ~18,0 ms`, **`p95 ~59,6 ms`**, `0%` błędów, `~141 RPS`. | ✅ Natywne `harness.run_load_test()` + `SLABudget`: `p50 ~17,0 ms`, **`p95 ~46,6 ms`**, `0%` błędów, `54–153 RPS`. | ❌ **Brak natywnej zdolności** do współbieżnego generowania obciążenia i pomiaru percentyla p95 bez pisania klasycznego kodu Pythona/k6. |

---

## 4. Audyt rzetelności metodologicznej (Fairness Audit)

Niezależny przegląd wszystkich plików w `benchmarks/scenarios.md`, `benchmarks/common/**`, `benchmarks/playwright_suite/**`, `benchmarks/reinwright_suite/**`, `benchmarks/ai_suite/**` oraz 3 plików JSON z wynikami potwierdził **wysoką rzetelność porównania (brak oszustw, sztucznego utrudniania czy manipulacji danymi)**:

- **Spójność parametrów:** Identyczny model (`anthropic/claude-haiku-4-5-20251001`, `temperature=0.0`), identyczne adresy URL, identyczny viewport (`1280x720`), identyczne limity timeout (`15s` akcja / `90s` cel / `10s` API), identyczny skrypt mutacji [dom_mutation.js](common/dom_mutation.js) w S3, identyczna funkcja wyceny [metrics.py](common/metrics.py) (`0` niezgodności kosztu na 54 rekordy) i wspólne liczniki `count_loc()` / `count_explicit_selectors()`.
- **Niezależność Pure-AI:** `benchmarks/ai_suite/` ma **zero importów Reinwrighta** i zero deterministycznych hooków telemetrycznych. (Sonda `browser-use 1.0.12` wykazała, że porzucił on Playwrighta na rzecz własnego CDP niekompatybilnego z `page.add_init_script()` w S3 — użycie kanonicznego `agent.py` na Playwright 1.66 + Anthropic API było w pełni uczciwym i czystym rozwiązaniem.)

### Udokumentowane niuanse i asymetrie (jawnie uwzględnione w interpretacji)

1. **Obejście `context=` w Reinwright (Błędy #2 i #3):** Testy S1 i S2 w Reinwright przekazują `context=_AI_CONTEXT` (wymuszający czysty JSON bez znaczników `<function_calls>` oraz użycie akcji `select` dla `<select>`). Jest to uczciwe obejście realnych błędów Reinwrighta v1.0.0 — **obie wcześniejsze porażki bez `context=` zostały zachowane jako dowody** w `benchmarks/reports/reinwright/friction_s2a_anthropic_xml/` oraz `friction_s1_select_loop_run1/`.
2. **Obejście `wait_for_load_state("load")` w Reinwright S2c (Błąd #4):** Ponieważ `PlaywrightDriver.goto()` ma na sztywno wpisane `wait_until="domcontentloaded"`, test S2c wywołuje jawnie `ai.driver.page.wait_for_load_state("load")`. Bez tej jednej linii Reinwright v1.0.0 również dawał FP (zachowany dowód: `friction_s2c_domcontentloaded/`).
3. **Batching akcji vs pojedynczy krok (Pure-AI vs Reinwright):** `agent.py` (Pure-AI) pozwala modelowi zwrócić **1–4 akcje na jedno wywołanie LLM** i wysyła skompresowane obrazy JPEG, natomiast Reinwright v1.0.0 wykonuje **1 akcję na 1 wywołanie LLM** na obrazach PNG z nakładką SoM. Wyjaśnia to niższy koszt cold-start Pure-AI w S1 (`$0.0349` vs `$0.0558`).
4. **Różnica narzutu startowego (subprocess vs in-process):** `run_benchmark.py` dla Playwright i Reinwright uruchamia osobny podproces `pytest` dla każdego runu (~1,5–4s narzutu startu i generowania raportów), podczas gdy runner Pure-AI wykonuje `execute_one()` in-process. W tabelach dla Reinwright podano obie wartości (`wall` i `evidence_duration_ms`).
5. **Niuans Pure-AI w S2c:** Pure-AI osiągnął `TN` w S2c nie przez przechwycenie wyjątku JS, lecz przez przeczytanie angielskiego tekstu na stronie demo (*„This page has a JavaScript error in the onload event”*). Na prawdziwej stronie produkcyjnej z cichym błędem JS byłby to `FP`.
6. **Różnica promptu S1 wpływająca na S3:** Prompt S1 Pure-AI zawierał jawne *„do NOT finish the order yet”*, czego brakowało w prompcie S1 Reinwright — przyczyniło się to do kliknięcia zmutowanego przycisku `Complete order` w Reinwright S3.
7. **Księgowanie LOC w S3/S4/S5:** W `ai_stuff.json` dla S3 zapisano jedynie LOC wrappera (`14`), bez wywoływanego pliku S1 (`71 LOC`), podczas gdy Playwright (`60`) i Reinwright (`65`) zliczają pełny test S1. Ponadto Pure-AI opiera się na `506 LOC` własnego silnika `agent.py`. W Reinwright S5 `121` z `225 LOC` to słownik specyfikacji OpenAPI.
8. **Różnica zakresu S2a:** Testy Playwright i Pure-AI prowadziły `error_user` aż do próby `Finish`, podczas gdy Reinwright zatrzymywał cel na `click Checkout` (`max_steps=10`). W praktyce obaj zawodnicy AI (Reinwright i Pure-AI) utknęli wcześniej na tej samej zepsutej stronie `inventory.html` (`MaxStepsExceededError` / `max_steps=10`).

---

## 5. Niezależne powtórzenia kontrolne (Wave 2 Spot-Checks) i Audyt Artefaktów

Wszystkie surowe logi zapisano w [audit_verification.log](audit_verification.log).

| Kontrola | Komenda / Zakres | Wynik niezależnej weryfikacji |
| :--- | :--- | :--- |
| **Playwright S1 + S3** | `test_s1_checkout.py` + `test_s3_dom_mutation.py` (`-p no:reinwright`) | ✅ **POTWIERDZONE:** `1 passed, 1 failed in 17.77s` — S1 `PASS`, S3 `FAIL` (`TimeoutError: 15000ms waiting for locator("#user-name")`). |
| **Reinwright S1 Replay** | `test_s1_checkout.py --reinwright-cache=replay` -> `audit_spotcheck_replay/` | ✅ **POTWIERDZONE:** `1 passed in 8.49s` (`6.95s` ev.), **`17/17` cache hits (`0` wywołań LLM dla `ai.achieve()`), ORAZ `1` żywe wywołanie LLM dla `ai.read()` (`1965 in + 41 out = 2006 tok`, `$0.00217`, raportowane jako `$0.0000`)** — niezależnie potwierdzono Bug #1 i Bug #5! |
| **Reinwright S2b + S2c** | `test_s2_zero_trust.py -k "s2b or s2c"` -> `audit_spotcheck_s2/` | ✅ **POTWIERDZONE:** `2 failed in 9.91s` — deterministyczne `InvariantViolationError`: S2b (`no_5xx` + `no_console_errors`), S2c (`no_page_errors`). |
| **Pure-AI S2b (`run99`)** | `test_s2b_http_500.py --ai-run-idx=99` -> `s2b_run99_transcript.json` | ✅ **POTWIERDZONE:** `1 passed in 9.18s` (`3` wywołania LLM, `$0.006452`). Transkrypt potwierdza autentyczny werdykt sędziego LLM: `"passed": true, "confidence": 0.95` mimo HTTP 500 (**Silent FP**). |
| **Walidacja raportów Reinwright** | `report.html`, `junit.xml`, `results.sarif` | ✅ **VALID:** `report.html` (`30 388 980 B` / `28,98 MiB`, poprawny HTML5 v2), `junit.xml` (poprawny XML: `8` testcases, `5` failures, `0` errors), `results.sarif` (poprawny JSON SARIF `2.1.0`, `9` reguł, `11` znalezisk S4). |
| **Audyt sekretów (Secret Scan)** | Skan 193 plików tekstowych pod `benchmarks/` (klucz czytany tylko w pamięci) | ✅ **0 WYCIEKÓW:** `0` dopasowań pełnego klucza API i jego 16-znakowego prefiksu. Jedyne wystąpienie ciągu `sk-ant-` to intencjonalny wzorzec regex w `benchmarks/playwright_suite/test_s4_audits.py:231`. |
| **Higiena repozytorium** | `ruff check src tests examples`, `pytest tests`, `git status --short` | ✅ **100% PASS:** `ruff` -> `All checks passed!`; `pytest tests` -> **`166 passed in 7.11s`**; `git diff --stat` -> **0 zmodyfikowanych plików śledzonych** (jedynie `benchmarks/` + wcześniejsze nieśledzone `docs/` i `uv.lock` z 14 gru). |

---

## 6. Gdzie wygrywa Playwright, gdzie Reinwright v1.0.0, a gdzie Pure-AI?

### Gdzie wygrywa **Playwright**
- **Maksymalna szybkość i zerowy koszt na stabilnych ścieżkach krytycznych:** `2,74s` w S1 przy `$0.00` i `0%` flakiness — w dużych regression suite'ach uruchamianych setki razy dziennie na stabilnym UI z dobrymi `data-testid` Playwright nadal pozostaje najszybszym i najtańszym silnikiem.
- **Pełna kontrola bez narzutu AI:** Dla zespołów, które już utrzymują własną warstwę fixture'ów Zero-Trust (`pageerror`/5xx), `axe-core` i osobne narzędzia Load (np. k6), Playwright jest przewidywalny i wolny od niespodzianek LLM.
- **Słabość:** Koszt utrzymania selektorów przy refaktorach UI (`0/3` w S3), brak domyślnej ochrony przed cichymi błędami (`6/9 FP` w S2) oraz bardzo dużo ręcznego kodu dla audytów Shift-Left (`381 LOC` w S4).

### Gdzie wygrywa **Reinwright v1.0.0**
- **Zero-Trust w standardzie — eliminacja cichych fałszywych pozytywów (`0/6 FP` w S2):** Automatyczna korelacja sieci (4xx/5xx), konsoli i `pageerror` z deterministycznymi asercjami (Pydantic, URL, tekst) sprawia, że „zielony test na zepsutej aplikacji” praktycznie znika.
- **Skonsolidowane audyty Shift-Left i testy API/Load + raportowanie klasy enterprise (S4 + S5):** W jednym frameworku `pytest`, przy **4x mniejszej liczbie LOC** w S4 (`96` vs `381`) i **0 wywołań LLM**, Reinwright dostarcza Core Web Vitals, 8 reguł WCAG, audyt nagłówków/ciasteczek/sekretów, walidację OpenAPI 3.0, współbieżny Load SLA oraz gotowe artefakty **HTML5 v2 + JUnit XML + SARIF 2.1.0** (gotowe pod GitHub Code Scanning).
- **Model ekonomiczny `record -> replay` dla testów bez selektorów:** W S1 replay zredukował koszt o **96,1%** i czas o **3,2x** przy **0 jawnych selektorach** (a po naprawie Bug #1 w `v1.0.1` osiągnie prawdziwe `0 LLM / $0.00` również z `ai.read()`).
- **Gdzie dziś jeszcze traci:** Dojrzałość integracji z Anthropic (`AnthropicProvider` bez natywnego `tools`/`tool_choice` i retry), luka w cache dla `ai.read()`, `wait_until="domcontentloaded"` w `ai.goto()` oraz słabsza od Pure-AI precyzja groundingu / brak batchingu akcji w scenariuszu mutacji DOM (S3).

### Gdzie wygrywa **Pure-AI („AI-stuff”)**
- **Najwyższa odporność na agresywny refaktor UI bez żadnej konserwacji (`2/2 PASS` w S3):** Dzięki elastycznemu odczytowi zrzutu ekranu + metadanych `<option>` + batchingowi akcji Pure-AI bezbłędnie poradził sobie ze zmianą wszystkich ID, klas, `data-test` i etykiet przycisków.
- **Szybkie prototypowanie eksploracyjne (smoke / ad-hoc):** Niski próg wejścia dla jednorazowych sprawdzeń wizualnych.
- **Gdzie przegrywa dyskwalifikująco dla CI/CD:** **Ciche fałszywe pozytywy** (HTTP 500 ocenione jako `PASS` z pewnością `0.95` w S2b), **całkowita ślepota na telemetrię niewidoczną na ekranie** (nagłówki HTTP, flagi ciasteczek, CWV w S4), brak natywnej walidacji OpenAPI/Load SLA (S5) oraz najwyższy bieżący koszt w CI (`$0.035–$0.051` za każdy pojedynczy uruchomiony test bez warstwy replay cache).

---

## 7. Dowody źródłowe i artefakty

- **Surowe wyniki JSON (zwalidowane schematem Pydantic):**
  - [reinwright.json](results/reinwright.json) (Reinwright **v1.4.0** S1–S5, 19 runów, **`19/19 = 100,0%` GT**, `$0.31837 USD`)
  - [reinwright_v140_extended.json](results/reinwright_v140_extended.json) (Reinwright **v1.4.0** Extended S6–S8, 9 runów, **`9/9 = 100,0%` GT**, **`$0.00000 USD`**)
  - [reinwright_v1_0_0.json](results/reinwright_v1_0_0.json) (archiwum przed Wave 3, 19 runów)
  - [playwright.json](results/playwright.json) (21 runów)
  - [ai_stuff.json](results/ai_stuff.json) (14 runów)
- **Zunifikowane raporty Reinwright v1.4.0:**
  - [report.html](reports/reinwright/report.html) (HTML5 v2, **`2,51 MiB` / `2 634 399 B`**, `-91,3%` vs v1.0.0)
  - [junit.xml](reports/reinwright/junit.xml) (JUnit XML, `6 588 B`, 8 testcases, 4 failures — S3 `[PASS]`)
  - [results.sarif](reports/reinwright/results.sarif) (SARIF 2.1.0, `17 074 B`, 9 reguł / 11 znalezisk)
  - [evidence.json](reports/reinwright/evidence.json) (**`2,31 MiB` / `2 427 151 B`**, `-89,1%` vs v1.0.0)
  - [trends_v140.html](reports/reinwright/trends_v140.html) (Offline HTML5 + Inline SVG Trends `v1.0.0 -> v1.2.0 -> v1.4.0`, **`15 843 B`**)
  - [extended_v140/report.html](reports/reinwright/extended_v140/report.html) (`59 617 B`), [extended_v140/evidence.json](reports/reinwright/extended_v140/evidence.json) (`17 652 B`), [extended_v140/junit.xml](reports/reinwright/extended_v140/junit.xml) (`971 B`), [extended_v140/results.sarif](reports/reinwright/extended_v140/results.sarif) (`419 B`) oraz próbka śladu [extended_v140/trace_sample/report.html](reports/reinwright/extended_v140/trace_sample/report.html) (`trace.zip` = `5 658 B`)
- **Transkrypty Pure-AI i logi niezależnej weryfikacji:**
  - [ai_stuff_artifacts/](results/ai_stuff_artifacts/) (w tym [s2b_run99_transcript.json](results/ai_stuff_artifacts/s2b_run99_transcript.json))
  - [audit_verification.log](audit_verification.log) (pełny zapis weryfikacji Wave 2 `v1.0.0`, Wave 3 `v1.2.0` oraz Wave 4 `v1.4.0`)
- **Status błędów i usprawnień (v1.0.0 -> v1.4.0):**
  - [V1_BUGS_AND_FINDINGS.md](V1_BUGS_AND_FINDINGS.md)
- **Specyfikacja i współdzielone narzędzia benchmarku:**
  - [scenarios.md](scenarios.md) | [metrics.py](common/metrics.py) | [dom_mutation.js](common/dom_mutation.js)
