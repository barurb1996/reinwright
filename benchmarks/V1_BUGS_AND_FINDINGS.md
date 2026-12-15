# Reinwright v1.0.0 -> v1.4.0 — Zweryfikowane Błędy, Status Napraw i Backlog

> **Źródło:** Niezależny audyt benchmarku Wave 2 (`v1.0.0`), Wave 3 (`v1.2.0`) oraz Wave 4 (**`v1.4.0`**) przeciwko `anthropic/claude-haiku-4-5-20251001` — **wszystkie 11/11 zgłoszeń (`RW-01`–`RW-11`) naprawione i zweryfikowane na żywo (`19/19 = 100,0%` Ground Truth Accuracy, `0 FP`, `0 FN`)**.

---

## Podsumowanie priorytetów i statusu w `v1.4.0`

| Wydanie docelowe | Priorytet | ID | Krótki tytuł | Lokalizacja w `src/reinwright/` | Status w `v1.4.0` |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **v1.0.1 (Hotfix)** | **P0** | `RW-01` | `AnthropicProvider` bez natywnego `tools`/`tool_choice` + kruche parsowanie JSON + brak retry + utrata tokenów przy `ProviderError` | `core/providers/anthropic.py`, `core/providers/base.py`, `core/agent.py` | **FIXED & VERIFIED** — natywne `tools`/`tool_choice`, `finally` token emission, parse retry; 19/19 runów v1.2.0 bez `_AI_CONTEXT` (`0` błędów formatu!) + testy w `tests/test_rw_regressions.py` |
| **v1.0.1 (Hotfix)** | **P0** | `RW-02` | `PlaywrightDriver.goto()` ma na sztywno `wait_until="domcontentloaded"` -> ciche FP dla błędów w `window.onload` | `core/driver.py`, `core/agent.py` | **FIXED & VERIFIED** — domyślne `wait_until="load"` + jawny parametr `wait_until`; live S2c `2/2 TN` (`0 FP`, `$0.00`) bez `wait_for_load_state("load")` + testy w `tests/test_rw_regressions.py` |
| **v1.0.1 (Hotfix)** | **P1** | `RW-03` | `AIDriver.read()` ignoruje `--reinwright-cache=replay` (nie umożliwia 100% replayu 0-LLM / `$0.00`) | `core/agent.py`, `core/replay_cache.py` | **FIXED & VERIFIED** — Live-DOM extraction recipe cache + Turbo Replay; live S1 `replay` `3/3 PASS` przy **`0` LLM calls (`0` achieve + `0` read), `$0.00000`, `1,24s` ev.** + testy w `tests/test_rw_regressions.py` i `tests/test_turbo_replay_and_batching.py` |
| **v1.0.1 (Hotfix)** | **P1** | `RW-04` | `plugin.py` odwołuje się do nieistniejącego `TestStatus.SKIPPED` (`AttributeError` przy pominiętych testach) | `types.py`, `harness/plugin.py`, `reporter/*` | **FIXED & VERIFIED** — `TestStatus.SKIPPED` dodane i obsłużone w pluginie, HTML5, JUnit (`<skipped/>`), SARIF i `summary.py` + testy w `tests/test_rw_regressions.py` |
| **v1.0.1 (Hotfix)** | **P1** | `RW-05` | Brak `claude-haiku-4-5` (i nowszych aliasów Anthropic) w `MODEL_PRICING_PER_1M` -> raportowane `$0.0000` | `core/providers/base.py` | **FIXED & VERIFIED** — dodano pełną rodzinę Claude 4.5/4.6 + obsługę prompt caching; w 19 live runach v1.2.0 `max_cost_diff_usd = $0.00000000` między `ev.token_usage.cost_usd` a cennikiem Anthropic |
| **v1.1.0 (Minor)** | **P1** | `RW-06` | Pętla kliknięć na natywnym `<select>`: brak listy `<option>` w groundingu i brak reguły w `ACTION_SYSTEM_PROMPT` | `core/grounding.py`, `core/providers/base.py`, `core/agent.py` | **FIXED & VERIFIED** — `ElementMark.options` + jawne reguły promptu + detektor pętli; live S1 `record` i S3 `heal` wybierają sortowanie w 1 kroku bez `_AI_CONTEXT` (`0` pętli!) |
| **v1.1.0 (Minor)** | **P2** | `RW-07` | Rozrost `report.html` (`30,4 MB` dla 8 testów) i `evidence.json` (`22,2 MB`) przez nieskompresowane PNG base64 | `core/grounding.py`, `core/agent.py`, `reporter/html_report.py` | **FIXED & VERIFIED** — kompresja JPEG (`quality=72, max_width=960`), `store_raw_step_screenshot=False`, `--reinwright-screenshots`; live raport 8 testów: **`2,38 MiB` HTML (`-91,8%`)** i **`2,18 MiB` JSON (`-89,7%`)** |
| **v1.1.0 (Minor)** | **P2** | `RW-08` | Precyzja groundingu S3, brak batchingu akcji (18 vs 11 wywołań LLM) oraz brak opcji fail-fast dla `expect_url` | `core/agent.py`, `core/grounding.py`, `harness/assertions.py` | **FIXED & VERIFIED** — dodano Form Action Batching (`18 -> 8` LLM calls w S1!), `until_url`, fail-fast `harness.require_url()` oraz dokończono grounding off-screen w `RW-11` -> live S3 `2/2 PASS` (`100%`) |
| **v1.1.0 (Minor)** | **P2** | `RW-09` | Brak flagi CLI `--reinwright-cache-dir` (cache zawsze w CWD `.reinwright-cache/`) | `harness/plugin.py` | **FIXED & VERIFIED** — natywna flaga `--reinwright-cache-dir` + env `REINWRIGHT_CACHE_DIR` + ini; w `benchmarks/reinwright_suite/conftest.py` usunięto ręczne nadpisanie `reinwright_agent_config` + testy w `tests/test_cli_and_aborted.py` |
| **v1.1.0 (Minor)** | **P3** | `RW-10` | `max_failed_requests=0` zgłasza fałszywe naruszenia dla anulowanych zasobów statycznych (`net::ERR_ABORTED`) przy nawigacji | `types.py`, `harness/evaluator.py` | **FIXED & VERIFIED** — `ignore_aborted_requests=True` (domyślnie) + `ignore_failure_patterns` + testy w `tests/test_cli_and_aborted.py` |
| **v1.2.1 -> v1.4.0** | **P2** | `RW-11` | Nowe znalezisko Wave 3: w S3 na zmutowanym DOM (a) `extractPrice()` doklejał tekst `"Put in basket"` z `.v2_pricebar` do linku `<a>` oraz (b) właściwy `<button>` spada poniżej viewportu (`y=1066 > 720`) bez sygnału off-screen CTA | `core/grounding.py`, `core/providers/base.py`, `types.py` | **FIXED & VERIFIED** — `extractPrice()` pomija kontenery z CTA + dodano `PageSnapshot.offscreen_summary` oraz regułę natychmiastowego scrollowania w `ACTION_SYSTEM_PROMPT`; live Wave 4 S3 `heal`: **`2/2 PASS` (`100%` Self-Healing, `18/18` kroków, `14` LLM, `$0.06729`/run, `34,13s` wall / `29,10s` ev.)**, dowody: [s3_heal_run1/evidence.json](reports/reinwright/runs/s3_heal_run1/evidence.json), [s3_heal_run2/evidence.json](reports/reinwright/runs/s3_heal_run2/evidence.json) |

---

## 1. Backlog `v1.0.1` (Hotfix — błędy funkcjonalne i niezawodnościowe)

### `RW-01` [P0] — `AnthropicProvider`: brak natywnego `tools`/`tool_choice`, kruchy parser JSON, brak retry i gubienie tokenów przy `ProviderError`
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/core/providers/anthropic.py:78-84` (`_messages_request` wysyła zwykły `messages` bez `tools`/`tool_choice` ani assistant prefill `"{"`, mimo że linie `112-115` przygotowują obsługę bloków `tool_use`!).
  - `src/reinwright/core/providers/base.py:113` (`_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", ...)` dopasowuje wyłącznie gdy **cała** odpowiedź jest jednym blokiem fence, więc dowolny wstęp tekstowy przed ```` ```json ```` omija regex; fallback `{...}` w liniach `134-141` zawodzi, gdy w preambule lub XML `<function_calls>` pojawiają się znaki `{`/`}` lub nawiasy).
  - `src/reinwright/core/agent.py:341-355` (`decide_action()` nie ma ponowienia przy `ProviderError`, a `self._emit_token_usage()` w linii `355` nigdy się nie wykonuje po wyjątku — realnie zużyte tokeny nie trafiają do `evidence.json`).
- **Dowód reprodukcji:**
  - [friction_s2a_anthropic_xml/pytest.log](reports/reinwright/friction_s2a_anthropic_xml/pytest.log) — `ProviderError: Provider 'anthropic' returned non-JSON output: "I'll help you complete this task step by step... <function_calls>..."`.
  - [friction_s1_select_loop_run1/pytest.log](reports/reinwright/friction_s1_select_loop_run1/pytest.log) — `ProviderError` na preambule tekstowej przed ```` ```json ```` po 16 krokach.
- **Wpływ obserwowany w benchmarku:** Bez obejścia w postaci jawnego `context=_AI_CONTEXT` w każdym teście E2E, `claude-haiku-4-5-20251001` losowo wysypywał przebiegi i tracił rozliczenie zużytych tokenów.
- **Proponowana poprawka:**
  1. W `AnthropicProvider._messages_request()` dodać wymuszony schemat `tools` + `tool_choice={"type": "tool", "name": "reinwright_action"}` (oraz analogicznie dla `extract()`), co gwarantuje poprawny JSON na poziomie API Anthropic.
  2. W `parse_json_payload()` użyć `re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", ...)` zamiast kotwic `^...$` oraz bezpiecznego skanera zbalansowanych klamer.
  3. W `AIDriver.achieve()` / `read()` emitować `self._read_provider_token_usage()` w bloku `finally` (nawet przy `ProviderError`) i dodać konfigurowalny `max_parse_retries=1..2` z informacją zwrotną o błędzie formatu.

---

### `RW-02` [P0] — `PlaywrightDriver.goto()` hardkoduje `wait_until="domcontentloaded"` -> cichy False Positive dla błędów w `window.onload`
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/core/driver.py:332-334`:
    ```python
    def goto(self, url: str) -> None:
        """Navigate the active page to `url`."""
        self._page.goto(url, wait_until="domcontentloaded", timeout=self._action_timeout_ms)
    ```
  - Brak parametru `wait_until` zarówno w `PlaywrightDriver.goto()`, jak i w `AIDriver.goto()`.
- **Dowód reprodukcji:**
  - [friction_s2c_domcontentloaded/pytest.log](reports/reinwright/friction_s2c_domcontentloaded/pytest.log) — `test_s2c_javascript_error` zakończył się wynikiem **`1 passed in 1.78s`** (`invariants_broken=0`), ponieważ test zakończył się zanim wykonał się handler `<body onload="javascriptError()">`!
- **Wpływ obserwowany w benchmarku:** W scenariuszu S2c (mającym demonstrować Zero-Trust!) domyślne `ai.goto()` wyprodukowało **Cichy Fałszywy Pozytyw**. Wymagało to jawnego obejścia `ai.driver.page.wait_for_load_state("load")` w `test_s2_zero_trust.py:77`.
- **Proponowana poprawka:**
  1. Zmienić domyślne `wait_until="load"` w `PlaywrightDriver.goto()` (spójnie z domyślnym zachowaniem Playwrighta) **lub** wyeksponować parametr `wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "load"` w `AIDriver.goto()` i `PlaywrightDriver.goto()`.
  2. Dodać test regresyjny z `<body onload="throw new Error('boom')">` sprawdzający, że `no_page_errors=True` wyłapuje błąd po zwykłym `ai.goto(...)`.

---

### `RW-03` [P1] — `AIDriver.read()` ignoruje `--reinwright-cache=replay` (niekompletny tryb Replay)
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/core/agent.py:529-611` (`AIDriver.read()` w ogóle nie odczytuje `self.config.cache_mode` ani nie korzysta z `ReplayCacheStore`; zawsze wywołuje `self.provider.extract(...)` w linii `556`).
- **Dowód reprodukcji:**
  - `benchmarks/results/reinwright.json` (`S1 [replay]`, runy 1–3) oraz niezależny spot-check w [audit_verification.log](audit_verification.log) (`benchmarks/reports/reinwright/audit_spotcheck_replay/evidence.json`): `steps=17`, `cache_hits=17`, `achieve_llm_calls=0`, ale **`read_llm_calls=1`** (`1965 in + 41 out = 2006 tok`, `$0.00217/run`).
- **Wpływ obserwowany w benchmarku:** Pomimo idealnego odtworzenia 17/17 kroków nawigacji z cache, żaden test używający `ai.read()` nie jest w stanie działać w CI w trybie `replay` z **0 wywołań LLM / `$0.00` / bez klucza API**.
- **Proponowana poprawka:**
  1. Dodać opcjonalną strategię dla `ai.read()` w trybie `record`/`replay`: przy `record` zapisać deterministyczny ekstraktor (np. klucz cache oparty o `(url, prompt, schema_hash)` -> ścieżki/selektory węzłów tekstowych lub wzorzec parsowania DOM) albo — w wariancie minimalnym — udokumentować jawny parametr `cache_extraction` / wspierać deterministyczny `dom_extract` podczas `replay` (z ostrzeżeniem, że nigdy nie wolno zwracać „zamrożonego” JSON-a bez ponownego odczytu żywego DOM, aby nie złamać zasady Zero-Trust!).

---

### `RW-04` [P1] — `AttributeError: TestStatus.SKIPPED` w pluginie pytest dla testów pominiętych
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/harness/plugin.py:505-506`:
    ```python
    elif setup_skipped or call_skipped:
        status = TestStatus.SKIPPED
    ```
  - `src/reinwright/types.py:56-64`: enum `TestStatus` definiuje wyłącznie `PASSED`, `FAILED`, `ERROR` — **`SKIPPED` nie istnieje**.
- **Wpływ:** Każdy test z aktywnym fixture'em Reinwrighta oznaczony `@pytest.mark.skip` lub wywołujący `pytest.skip()` rzuci `AttributeError` w teardownie pluginu.
- **Proponowana poprawka:** Dodać `SKIPPED = "skipped"` do `TestStatus` w `src/reinwright/types.py` oraz obsłużyć go w `html_report.py`, `junit.py` (`<skipped/>`) i `summary.py`, dodając test jednostkowy z `pytest.skip()`.

---

### `RW-05` [P1] — Brak `claude-haiku-4-5` w `MODEL_PRICING_PER_1M` (raportowane `$0.0000`)
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/core/providers/base.py:17-40` — tabela Anthropic kończy się na `claude-3-5-haiku` (`$0.80 / $4.00`) i `claude-sonnet-4` / `claude-opus-4`; brak `claude-haiku-4-5`, `claude-sonnet-4-5`, `claude-opus-4-5` itp. Funkcja `estimate_cost_usd()` (linie `43-60`) zwraca `0.0` dla nierozpoznanych modeli.
- **Dowód reprodukcji:** Wszystkie logi Reinwright (np. `audit_spotcheck_replay`: `LLM Cost: 2006 tokens ($0.0000)` mimo realnego kosztu `$0.00217`).
- **Wpływ obserwowany w benchmarku:** Wewnętrzne budżety kosztowe (`max_cost_usd` w `harness.invariants()`) oraz raport HTML/CLI pokazują `$0.0000` dla `claude-haiku-4-5-20251001`, wyłączając skutecznie budżetowanie USD.
- **Proponowana poprawka:** Zaktualizować `MODEL_PRICING_PER_1M` o aktualną rodzinę modeli Claude 4.5 (`claude-haiku-4-5`: `(1.00, 5.00)`, `claude-sonnet-4-5`: `(3.00, 15.00)`, `claude-opus-4-5`), a dla nierozpoznanego modelu logować ostrzeżenie zamiast cichego `0.0` (lub umożliwić nadpisanie cennika w `ProviderConfig`).

---

## 2. Backlog `v1.1.0` (Minor — grounding, wydajność, raportowanie i ergonomia)

### `RW-06` [P1] — Pętla kliknięć na natywnym `<select>`: brak listy `<option>` w groundingu i reguły w `ACTION_SYSTEM_PROMPT`
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/core/grounding.py:191-194` — dla `tag === 'select'` zbierana jest tylko bieżąca wartość (`selected.text`), bez strukturalnej listy dostępnych opcji (`[{value, text, selected}]`).
  - `src/reinwright/core/providers/base.py:94-100` — `ACTION_SYSTEM_PROMPT` nie instruuje modelu, aby dla `<select>` zawsze używał `action="select"` zamiast `click`.
- **Dowód reprodukcji:** [friction_s1_select_loop_run1/pytest.log](reports/reinwright/friction_s1_select_loop_run1/pytest.log) — model 13 razy z rzędu klikał element `<select>` (mark 3), ponieważ natywny popup `<select>` w headless Chromium jest niewidoczny na zrzutach ekranu i w DOM.
- **Proponowana poprawka:**
  1. W `grounding.py` dołączyć pole `options: list[dict[str, str | bool]]` dla elementów `<select>` i wypisać je w `format_marks_for_prompt()`.
  2. Dodać jawną regułę w `ACTION_SYSTEM_PROMPT`: *„For `<select>` dropdowns, NEVER use `click` to open them; always use `action: 'select'` with `mark_id` and `text` set to an option's label or value.”*
  3. Rozważyć prosty detektor pętli w `AIDriver.achieve()` (np. 3 identyczne akcje na tym samym URL i marku -> wskazówka w historii lub wczesne przełączenie strategii).

---

### `RW-07` [P2] — Rozrost raportu `report.html` (`30,4 MB` dla 8 testów) i `evidence.json` (`22,2 MB`)
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/core/agent.py:464-476` zapisuje dla każdego kroku **dwa** pełne nieskompresowane obrazy PNG base64 (`screenshot_b64` + `annotated_screenshot_b64`).
  - `src/reinwright/reporter/html_report.py` wkleja wszystkie obrazy bezpośrednio jako `data:image/png;base64,...`.
- **Dowód reprodukcji:** Zunifikowany raport 8 testów w [report.html](reports/reinwright/report.html) zajmuje **30 388 980 B (`28,98 MiB`)**, a [evidence.json](reports/reinwright/evidence.json) **22 192 005 B (`21,16 MiB`)**. Przy zestawie 100 testów raport przekroczyłby ~350 MB i blokował przeglądarki oraz limity artefaktów CI.
- **Proponowana poprawka:**
  1. Konwertować osadzane zrzuty ekranu do **JPEG (quality 70–75) lub WebP** oraz opcjonalnie skalować szerokość (np. `max_width=960`), co zmniejsza rozmiar o **75–90%** bez utraty czytelności.
  2. Nie duplikować surowego i adnotowanego zrzutu w `evidence.json`, gdy nakładka SVG jest i tak renderowana w HTML.
  3. Dodać tryb `--reinwright-screenshots=on-failure | jpeg | external` (zapis osobnych plików obok `report.html`).

---

### `RW-08` [P2] — Precyzja groundingu na zmutowanym DOM (S3), brak batchingu akcji oraz brak fail-fast `expect_url`
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/core/agent.py:341-484` — pętla wykonuje ściśle 1 akcję na 1 zapytanie LLM (w S1: 17 wywołań `achieve` vs 9 w Pure-AI z batchingiem 1–4 akcji na tej samej stronie).
  - `src/reinwright/harness/assertions.py` — `harness.expect_url()` jest wyłącznie miękką (odroczoną) asercją.
- **Dowód reprodukcji:** [runs/s3_heal_run1/pytest.log](reports/reinwright/runs/s3_heal_run1/pytest.log) — w S3 Reinwright uleczył 15/15 kroków na zmutowanym DOM, lecz omyłkowo kliknął link karty produktu zamiast `Put in basket`, następnie przestrzelił `checkout-step-two.html` do `checkout-complete.html`, a mimo niespełnionego `harness.expect_url("checkout-step-two.html")` test wykonał jeszcze niepotrzebne wywołanie `ai.read()` przed `SensorValidationError`.
- **Proponowana poprawka:**
  1. W `grounding.py` poprawić rozróżnianie kontenerów/kart od przycisków CTA (wyraźniejsze etykiety tagów/ról + kontekst rodzica dla powtarzających się przycisków w listach kart).
  2. Rozważyć opcjonalny **action batching** dla formularzy na tej samej stronie (np. `fill` + `fill` + `click` w 1 turze LLM — potencjalne -30–40% kosztu i czasu cold/heal).
  3. Dodać parametr `fail_fast: bool = False` (lub metodę `harness.require_url(...)`) przerywającą test przed kolejnymi kosztownymi krokami LLM, gdy stan strony jest już błędny.

---

### `RW-09` [P2] — Brak flagi CLI `--reinwright-cache-dir`
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/harness/plugin.py:107-113` — plugin posiada `--reinwright-cache` (`off|record|replay|heal`), ale brak flagi CLI/ini do ustawienia ścieżki katalogu cache (`AgentConfig.cache_dir` ma na sztywno domyślne `.reinwright-cache` w CWD).
- **Wpływ obserwowany w benchmarku:** Aby uniknąć zaśmiecania katalogu głównego repozytorium i odizolować cache dla S3 `heal`, trzeba było nadpisać całą fixture `reinwright_agent_config` w `benchmarks/reinwright_suite/conftest.py:50-69`.
- **Proponowana poprawka:** Dodać `--reinwright-cache-dir` (oraz zmienną środowiskową `REINWRIGHT_CACHE_DIR`) w `plugin.py` i przekazywać ją do `AgentConfig(cache_dir=...)`.

---

### `RW-10` [P3] — `max_failed_requests=0` flaguje anulowane zasoby statyczne (`net::ERR_ABORTED`) przy nawigacji
- **Zweryfikowana lokalizacja w kodzie:**
  - `src/reinwright/harness/evaluator.py:399-410`:
    ```python
    if invariants.max_failed_requests is not None:
        failed_requests = [rec for rec in checked_network if rec.failed]
    ```
  - Brak rozróżnienia między prawdziwym błędem transportu/DNS/TLS (`ERR_CONNECTION_REFUSED`, `ERR_NAME_NOT_RESOLVED`) a normalnym przerwaniem żądania w locie podczas przejścia między stronami (`net::ERR_ABORTED`).
- **Proponowana poprawka:** Dodać opcję `ignore_aborted_requests: bool = True` (lub `ignore_failure_patterns: list[str]`) w `InvariantConfig`, aby domyślnie nie podnosić fałszywych alarmów dla `net::ERR_ABORTED` na obrazkach/czcionkach podczas nawigacji SPA/MPA.
