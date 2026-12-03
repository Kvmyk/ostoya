# SPEC: ostoya — adaptacyjna obrona kryptograficzna i przed atakami (w tym agentowymi)

> Nazwa `ostoya` jest robocza. Zmień ją przed pierwszym wydaniem.
> Ten plik opisuje, CO zbudować. Zasady pracy agenta są w `AGENTS.md`.

## 1. Cel

`ostoya` to narzędzie open source (MIT) dla homelabów i małych firm, złożone z czterech modułów na wspólnym rdzeniu:

1. **Moduł Krypto:** pilnuje, żeby kryptografia na wszystkich maszynach była zgodna z aktualnymi zaleceniami (NIST, NSA CNSA 2.0, BSI, NCSC). Sprawdza algorytmy i klucze, a gdy zalecenia się zmienią, bezpiecznie je wymienia, testuje i w razie problemu cofa.
2. **Moduł Obrona:** wykrywa ataki (także prowadzone przez autonomiczne agenty AI), śledzi je jako incydenty, reaguje w bezpiecznym zakresie i stale się aktualizuje o nowe metody ataku.
3. **Moduł Łatki:** automatycznie instaluje poprawki bezpieczeństwa (pakiety systemowe, obrazy kontenerów), zakłada tymczasowe „wirtualne łatki” na luki bez dostępnej poprawki, a z modułem Agent przygotowuje poprawki kodu jako pull requesty. Szczegóły w sekcji 15.
4. **Moduł Agent (opcjonalny, domyślnie wyłączony):** tryb agent kontra agent. Agent AI obrońcy (model użytkownika w trybie BYOK albo lokalny) bada ataki na żywo i dostosowuje obronę, ale działa wyłącznie przez tę samą bramkę bezpieczeństwa co reszta systemu. Szczegóły w sekcji 16.

Rdzeń wspólny dla wszystkich: polityki i paczki treści podpisywane przez opiekunów, transakcyjne wdrażanie zmian z wycofaniem, podpisany log audytu, raporty.

## 2. Kontekst (dlaczego teraz)

- W grudniu 2026 NSA wezwała do natychmiastowego przyspieszenia migracji na kryptografię postkwantową (PQC) po nieujawnionych odkryciach firm AI w kryptoanalizie. Osiem dużych firm poparło te zalecenia.
- Anthropic opublikował prace obniżające długoterminowe zaufanie do struktur kratowych (podstawa ML-KEM i ML-DSA), bez praktycznego wpływu na dzisiejsze systemy. Wniosek: zalecenia będą się zmieniać, więc narzędzie musi umieć szybko przełączać algorytmy (crypto-agility).
- Autonomiczne agenty AI zaczynają być używane do ataków. Badania (np. LLM Agent Honeypot, Palisade Research, arXiv:2410.13919) pokazują, że takie agenty da się wykrywać połączeniem pułapek z prompt injection i analizy czasu reakcji.

## 3. Zasada adaptacji „niezależnie od czasu powstania ataku”

Żadne narzędzie nie zna z góry wszystkich przyszłych ataków. Dlatego moduł Obrona opiera się na trzech warstwach, z których dwie nie zależą od wiedzy o konkretnym ataku:

| Warstwa | Wykrywa | Zależy od wiedzy o ataku? |
| --- | --- | --- |
| Reguły (sygnatury) | Znane techniki | Tak: aktualizowane z podpisanych paczek treści |
| Zachowanie (anomalie) | Odchylenia od normalnej pracy hosta | Nie: porównuje z własną linią bazową |
| Pułapki (deception) | Każdego, kto dotknie przynęty | Nie: legalny użytkownik nigdy nie dotyka przynęty |

Do tego śledzenie: każde wykrycie staje się incydentem z osią czasu i mapowaniem na MITRE ATT&CK oraz MITRE ATLAS (techniki ataków z użyciem i na systemy AI).

## 4. Zakres

### W zakresie

**Moduł Krypto**

| Obszar | Co robi |
| --- | --- |
| SSH (OpenSSH) | Ustawia `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms` według polityki. Rotuje klucze hosta. Opcjonalnie prowadzi własny urząd certyfikacji SSH (SSH CA). |
| TLS w nginx | Protokoły, grupy wymiany klucza (`ssl_ecdh_curve`), szyfry. Odnawianie certyfikatów przez ACME ze wskazanym typem klucza. |
| TLS w Caddy | `curves`/protokoły w Caddyfile lub JSON, wymuszenie typu klucza certyfikatu. |
| WireGuard | Skoordynowana rotacja par kluczy na obu końcach tunelu. PSK jako warstwa postkwantowa, z rotacją. |

**Moduł Obrona**

| Obszar | Co robi |
| --- | --- |
| Zbieranie zdarzeń | journald (sshd, sudo), logi dostępu nginx/Caddy, alerty CrowdSec, opcjonalnie Suricata `eve.json` i auditd. Normalizacja do wspólnego schematu. |
| Reguły | Silnik reguł Sigma na znormalizowanych zdarzeniach. Reguły z podpisanych paczek treści. |
| Anomalie | Linie bazowe per host i usługa, wyjaśnialna punktacja (bez modeli typu czarna skrzynka w v1.0). |
| Detekcja agentów AI | Heurystyki czasowe i sekwencyjne, pułapki prompt injection z unikalnymi tokenami w usługach-przynętach. |
| Pułapki | Honeypot SSH i HTTP, fałszywe dane uwierzytelniające (canary), opcjonalny tarpit. |
| Reakcje | Tymczasowe blokady i ograniczanie ruchu automatycznie. Reszta wyłącznie po zatwierdzeniu. |
| Śledzenie | Incydenty, oś czasu, mapowanie ATT&CK/ATLAS, raporty, powiadomienia. |

**Moduł Łatki** (sekcja 15)

| Obszar | Co robi |
| --- | --- |
| Pakiety systemowe | Aktualizacje bezpieczeństwa z oficjalnych repozytoriów dystrybucji, restart usług, okna serwisowe, canary, wycofanie. |
| Obrazy kontenerów | Aktualizacja obrazów w Docker Compose / Podman do nowszych, zweryfikowanych wersji. |
| Wirtualne łatki | Tymczasowe zabezpieczenie luki bez dostępnej poprawki (reguła w nginx/Caddy, reguła WAF CrowdSec AppSec, wyłączenie modułu), z TTL. |
| Łatki kodu (z modułem Agent) | Poprawka w repozytorium użytkownika, testy, pull request. Nigdy automatyczny merge. |

**Moduł Agent** (sekcja 16)

| Obszar | Co robi |
| --- | --- |
| Tryb `advisor` | Wyjaśnia incydenty, streszcza raporty, proponuje reguły, reakcje i łatki kodu. Sam niczego nie zmienia. |
| Tryb `defender` (agent kontra agent) | Bada ataki na żywo, dostosowuje pułapki, sam stosuje wyłącznie akcje z bezpiecznego zakresu. |
| BYOK | Klucz API użytkownika (np. Anthropic, OpenAI, API zgodne z OpenAI) albo lokalny model (Ollama, llama.cpp). |

**Wspólne:** raporty JSON, CycloneDX 1.6 (CBOM), SARIF 2.1.0, HTML. Podpisane profile polityk i paczki treści.

### Poza zakresem (nie implementuj)

- Własny silnik analizy pakietów (do tego jest Suricata, integrujemy się z nią).
- Własny skaner podatności i własna baza luk. Korzystamy z metadanych bezpieczeństwa menedżerów pakietów dystrybucji, OSV i CISA KEV; wyniki Trivy, Grype czy OSV-Scanner można importować jako kontekst.
- Własne implementacje algorytmów kryptograficznych.
- **Odwet (hack-back) i jakiekolwiek działania poza infrastrukturą użytkownika.**
- Czat i przyjmowanie poleceń w języku naturalnym, także w module Agent. Agent nie przyjmuje poleceń tekstowych od nikogo.
- Automatyczny merge i automatyczne wdrażanie kodu napisanego przez AI.
- Panel WWW (po v1.0).
- Windows i macOS jako cele.

## 5. Stack

- **Go 1.27+** (`crypto/mlkem`, `crypto/mldsa`, hybrydowy TLS w `crypto/tls`). Przed użyciem konkretnej grupy TLS sprawdź w dokumentacji Go, że jest dostępna.
- SSH jako transport: `golang.org/x/crypto/ssh`.
- Silnik Sigma: oceń istniejące biblioteki Go (np. `github.com/runreveal/sigmalite`, `github.com/bradleyjkemp/sigma-go`) pod kątem licencji, utrzymania i zgodności ze specyfikacją Sigma. Wybór uzasadnij w ADR.
- Konfiguracja, polityki, paczki treści: YAML + JSON Schema (tryb ścisły).
- Stan i incydenty: SQLite bez CGO (np. `modernc.org/sqlite`).
- Integracja z CrowdSec przez jego lokalne API (LAPI): odczyt alertów, zapis decyzji o blokadzie.
- Moduł Łatki: wywołania `apt`/`dnf` i `docker compose`/`podman` przez transport (bez własnego menedżera pakietów). Snapshoty przez btrfs, ZFS lub LVM, jeśli host je ma.
- Moduł Agent: klient HTTP do API zgodnych z OpenAI oraz API Anthropic, klient Ollama. Wymuszanie formatu wyjścia przez JSON Schema po stronie ostoi, niezależnie od funkcji dostawcy.
- Wydania: goreleaser, cosign, SBOM CycloneDX.
- Licencja: **MIT**. Kod i dokumentacja w repozytorium: **po angielsku**.

## 6. Architektura

```
cmd/
  ostoya/                # CLI: ostoya crypto ..., ostoya defend ..., ostoya run
  ostoya-trap/           # lekki proces usług-przynęt (honeypot SSH/HTTP), uruchamiany osobno
internal/
  core/
    policy/               # profile krypto, wersje, monotoniczność, weryfikacja podpisów
    content/              # paczki treści obrony: reguły, mapowania, szablony pułapek
    signing/              # podpisy Ed25519 + ML-DSA-65, próg M z N
    plan/                 # stan vs cel -> lista zmian
    apply/                # backup, zapis, walidacja, reload, health-check, dead man's switch, rollback
    transport/            # lokalnie lub przez SSH
    audit/                # log audytu: łańcuch skrótów + podpisy
    report/               # JSON, CBOM, SARIF, HTML
    notify/               # ntfy, webhook
  crypto/
    probe/                # SSH KEXINIT, TLS handshake
    inventory/
    plugins/{sshd,nginx,caddy,wireguard,sshca,acme}/
  defend/
    collect/              # journald, logi nginx/Caddy, CrowdSec, Suricata, auditd, zdarzenia pułapek
    event/                # znormalizowany schemat zdarzenia
    detect/
      rules/              # silnik Sigma
      anomaly/            # linie bazowe i punktacja
      agent/              # heurystyki agentów AI
    deception/            # konfiguracja pułapek, tokeny canary, rejestr przynęt
    incident/             # korelacja zdarzeń w incydenty, oś czasu, ATT&CK/ATLAS
    respond/              # reakcje w bezpiecznym zakresie, przez core/apply
  patch/
    packages/             # apt, dnf: aktualizacje bezpieczeństwa, needrestart, okna serwisowe
    containers/           # obrazy w compose/podman, pinning po digest
    virtual/              # wirtualne łatki z TTL (nginx, Caddy, CrowdSec AppSec)
    snapshot/             # btrfs, ZFS, LVM; fallback: downgrade z cache pakietów
    code/                 # łatki kodu z modułem Agent: gałąź, testy w sandboxie, pull request
  agent/
    llm/                  # klienci BYOK: Anthropic, OpenAI-compatible, Ollama
    quarantine/           # model w kwarantannie: czyta dane atakującego, zwraca tylko JSON
    planner/              # model planujący: widzi tylko dane strukturalne, wywołuje narzędzia
    tools/                # wąskie API narzędzi agenta (bez powłoki)
    gate/                 # deterministyczna bramka: walidacja, limity, zakres, core/apply
    privacy/              # pseudonimizacja danych przed wysłaniem do API
    budget/               # limity kosztu, tokenów i akcji, kill switch
content/                  # źródła paczek treści (budowane i podpisywane w CI)
policies/                 # źródła profili krypto
schemas/                  # JSON Schema
lab/                      # docker compose: cele, atakujący, CrowdSec, ACME
docs/adr/
```

### Interfejs wtyczki modułu Krypto

```go
type Plugin interface {
    Name() string
    Detect(ctx context.Context, h Host) (bool, error)
    Inspect(ctx context.Context, h Host) (State, error)
    Plan(ctx context.Context, current State, target Profile) ([]Change, error)
    Apply(ctx context.Context, h Host, c Change) (Applied, error)
    Verify(ctx context.Context, h Host, c Change) error
    Rollback(ctx context.Context, h Host, a Applied) error
}
```

### Interfejsy modułu Obrona

```go
type Collector interface {
    Name() string
    Run(ctx context.Context, out chan<- event.Event) error
}

type Detector interface {
    Name() string
    // Evaluate zwraca zero lub więcej wykryć dla zdarzenia (może korzystać ze stanu, np. linii bazowej).
    Evaluate(ctx context.Context, e event.Event) ([]Detection, error)
}

type Responder interface {
    Name() string
    // Propose zamienia incydent na propozycje reakcji. Nie wykonuje ich.
    Propose(ctx context.Context, inc incident.Incident) ([]Response, error)
    // Execute wykonuje reakcję przez core/apply (backup, audyt, wycofanie, TTL).
    Execute(ctx context.Context, r Response) (Applied, error)
}
```

Dopracuj typy w C0 i opisz je w ADR.

## 7. Moduł Krypto: polityki

| Poziom | Wymiana klucza TLS | SSH KexAlgorithms | Znaczenie |
| --- | --- | --- | --- |
| 3 | SecP384r1MLKEM1024 | mlkem1024nistp384-sha384 (jeśli dostępny) | Hybrydowy wzmocniony |
| 2 | X25519MLKEM768 | mlkem768x25519-sha256, sntrup761x25519-sha512 | Hybrydowy (domyślny cel) |
| 1 | X25519, P-256, P-384 | curve25519-sha256 | Klasyczny, przejściowo |
| 0 | TLS 1.0/1.1, RSA < 2048, SHA-1 | diffie-hellman-group* | Zakazany |

Poziomy i listy algorytmów pochodzą z pliku profilu, nie z kodu.

```yaml
apiVersion: ostoya.dev/v1
kind: CryptoProfile
metadata:
  name: baseline-2026
  version: 3
  issued: 2026-12-10
  sources:
    - https://www.openssh.org/pq.html
spec:
  minimumLevel: 2
  tls:
    protocols: [TLSv1.3]
    groups: [X25519MLKEM768, X25519]
  ssh:
    kex: [mlkem768x25519-sha256, sntrup761x25519-sha512@openssh.com, curve25519-sha256]
    hostKeys: [ed25519]
  wireguard:
    requirePSK: true
    pskRotationDays: 30
  certificates:
    keyType: ecdsa-p384
    maxLifetimeDays: 90
```

Zasady: monotoniczność (nowa wersja nie obniża poziomu), podpis hybrydowy Ed25519 + ML-DSA-65 z progiem M z N (na start 1 z 1, docelowo 2 z 3), lista oficjalnych źródeł w każdym profilu, ręczne obniżenie tylko z `--allow-downgrade` i wpisem w audycie.

## 8. Moduł Obrona: szczegóły

### 8.1 Znormalizowane zdarzenie

Podzbiór pól w stylu Elastic Common Schema: `timestamp`, `host`, `service`, `source.ip`, `source.port`, `user`, `action`, `outcome`, `http.method`, `http.path`, `http.status`, `user_agent`, `process`, `labels`, `raw`. Pełny schemat w `schemas/event.json`.

### 8.2 Paczki treści (adaptacja przez aktualizacje)

Paczka treści to podpisany, wersjonowany zestaw:

- reguł Sigma (z odnośnikiem do źródła i licencji każdej reguły),
- mapowań reguł na techniki MITRE ATT&CK i ATLAS,
- heurystyk agentów AI (progi czasowe, wzorce sekwencji) jako dane, nie kod,
- szablonów pułapek (odpowiedzi honeypotów, treści przynęt),
- domyślnych progów reakcji.

Paczki są budowane w CI projektu z wybranych źródeł (np. SigmaHQ, mapowania MITRE), z automatycznym sprawdzeniem licencji. Przed włączeniem źródła sprawdź jego licencję i zapisz wynik w ADR. Paczki nie mogą wyłączać reguł po cichu: usunięcie reguły wymaga wpisu w changelogu paczki. Zasady podpisów jak dla profili krypto.

```yaml
apiVersion: ostoya.dev/v1
kind: DefenseContent
metadata:
  name: core-detections
  version: 12
  issued: 2026-12-10
spec:
  sigma:
    - path: rules/ssh_bruteforce.yml
      source: https://github.com/SigmaHQ/sigma
      license: DRL-1.1
      attack: [T1110]
  agentHeuristics:
    interCommandSeconds: { min: 1.5, max: 20 }   # przykład: progi do kalibracji na labie
  responses:
    tempBlockTTL: 4h
    maxAutoBlocksPerMinute: 20
```

Wartości liczbowe w przykładach są szkicem. Kalibruj je na labie i opisz w ADR.

### 8.3 Anomalie (adaptacja lokalna)

- Linie bazowe per host i usługa, uczone ciągle (np. średnia krocząca EWMA i odchylenie): logowania wg godziny i źródła, nowe nasłuchujące porty, nowe połączenia wychodzące, tempo żądań HTTP na adres IP, udział odpowiedzi 4xx.
- Każde wykrycie anomalii zawiera wyjaśnienie: jaka cecha, jaka wartość, jaka norma.
- Oznaczenie fałszywego alarmu przez operatora koryguje próg lokalnie, w granicach z paczki treści (nie da się w ten sposób wyłączyć detekcji całkowicie).
- Okres uczenia na start (np. 7 dni) w trybie tylko obserwacji.

### 8.4 Detekcja agentów AI

- **Pułapki z prompt injection:** usługi-przynęty (honeypot SSH, endpointy HTTP typu `/admin`, `/.env`) zawierają ukryte instrukcje dla modeli językowych z unikalnym tokenem per sesja. Pojawienie się tokenu w kolejnym żądaniu lub poleceniu oznacza atakującego, który wykonuje polecenia jak agent LLM.
- **Analiza czasu:** odstępy między poleceniami lub żądaniami typowe dla agentów (wolniejsze niż skrypty, szybsze i bardziej regularne niż człowiek). Progi z paczki treści.
- **Wzorce sekwencji:** systematyczne przeszukiwanie, nietypowa kolejność narzędzi.
- **Ważne:** pułapki z instrukcjami dla modeli wolno umieszczać wyłącznie w usługach-przynętach, nigdy w treściach dla prawdziwych użytkowników.

### 8.5 Pułapki (deception)

- `ostoya-trap`: lekki honeypot SSH (sesja do fałszywej powłoki, bez wykonywania prawdziwych poleceń) i HTTP. Działa jako osobny proces z minimalnymi uprawnieniami, w izolacji (systemd sandbox lub kontener).
- Canary: fałszywe dane uwierzytelniające (np. klucz SSH, token API w pliku `.env` przynęty), które działają wyłącznie wobec usług-przynęt. Każde użycie = incydent o wysokiej pewności.
- Tarpit (opcjonalnie): spowalnianie odpowiedzi przynęty, żeby zużyć czas i budżet automatycznego atakującego.

### 8.6 Incydenty i śledzenie

- Korelacja wykryć w incydenty (to samo źródło, okno czasu, ten sam host).
- Każdy incydent: oś czasu, techniki ATT&CK/ATLAS, poziom pewności, powiązane zdarzenia, podjęte i proponowane reakcje.
- `ostoya defend report` (JSON, HTML) i cotygodniowe podsumowanie przez powiadomienia.

### 8.7 Reakcje (bezpieczny zakres)

| Rodzaj | Przykłady | Tryb |
| --- | --- | --- |
| Automatyczne | Tymczasowa blokada IP z TTL (decyzja CrowdSec lub zbiór nftables), ograniczenie tempa, przekierowanie do tarpitu | Same, w limitach z paczki treści |
| Po zatwierdzeniu | Stała blokada, wyłączenie konta, zatrzymanie usługi, izolacja hosta, rotacja kluczy przez moduł Krypto | `ostoya defend approve <id>` |
| Zakazane | Blokada adresów z listy dozwolonych (sieci administratora), odwet, działania poza infrastrukturą użytkownika | Nigdy |

Zabezpieczenia przed nadużyciem reakcji (atakujący może próbować wywołać masowe blokady):

- limit automatycznych blokad na minutę; po przekroczeniu reakcje automatyczne zatrzymują się i wysyłany jest alert,
- lista dozwolonych adresów obowiązkowa w `ostoya init`,
- każda reakcja przechodzi przez `core/apply` (audyt, TTL, wycofanie).

### 8.8 Źródła wiedzy i kanały aktualizacji

Wiedza trafia do instalacji użytkownika wyłącznie jako podpisane paczki. Klient nigdy sam nie czyta internetu w poszukiwaniu zaleceń ani reguł (ryzyko fałszywych zaleceń i prompt injection).

**Źródła** (pobierane codziennie przez CI projektu; licencję każdego źródła sprawdź i zapisz w ADR):

| Obszar | Źródła |
| --- | --- |
| Kryptografia | NIST, NSA CNSA 2.0, BSI, NCSC, ANSSI; dokumentacja OpenSSH, OpenSSL, nginx, Caddy |
| Techniki ataków | SigmaHQ, MITRE ATT&CK, MITRE ATLAS, scenariusze CrowdSec Hub |
| Aktywnie wykorzystywane luki | CISA KEV (kontekst incydentów) |
| Agenty AI | Publikacje badawcze (np. arXiv:2410.13919), przekładane na heurystyki zapisane jako dane |

**Kanały:**

| Kanał | Co może zawierać | Kto podpisuje | Częstotliwość |
| --- | --- | --- | --- |
| `fast` | Wyłącznie dodanie nowych reguł wykrywania i ich mapowań ATT&CK/ATLAS | Klucz CI (osobny, o niższym poziomie zaufania), po przejściu testów na labie | Codziennie, automatycznie |
| `stable` | Profile krypto, progi, heurystyki, reakcje, zmiana i usuwanie reguł | Opiekunowie (próg M z N) | Według potrzeb; pilne wydania w ciągu godzin |

Zasady:

- Klient (`ostoya run`) sprawdza aktualizacje co godzinę (konfigurowalne), weryfikuje podpis i stosuje paczkę bez udziału użytkownika. Wysyła powiadomienie, co się zmieniło.
- Klient odrzuca paczkę z kanału `fast`, która zawiera cokolwiek poza dodaniem reguł wykrywania (np. zmianę reakcji, wyłączenie reguły, profil krypto). Wymuszone schematem i kodem, z testami.
- Reguły z kanału `fast` mają poziom pewności `experimental`: tworzą alerty, ale nie uruchamiają reakcji automatycznych. Dopiero przeniesienie do `stable` to umożliwia.
- Pipeline CI kanału `fast`: pobranie źródeł → normalizacja → sprawdzenie licencji → test na labie (reguła wykrywa próbkę ataku i daje zero alertów na próbce zwykłego ruchu) → podpis → wydanie.
- Klucz CI przechowywany jako sekret chronionego środowiska GitHub, rotowany. Klienci mają jego klucz publiczny osobno od kluczy opiekunów i akceptują nim wyłącznie kanał `fast`.
- Użytkownik może wyłączyć kanał `fast` i korzystać tylko ze `stable`.
- Adaptacja lokalna (8.3) i pułapki (8.5) działają niezależnie od kanałów, także gdy aktualizacje przestaną przychodzić.

## 9. Bezpieczne wdrażanie (rdzeń, wspólne dla wszystkich modułów)

1. **Backup** zmienianych plików z sumą kontrolną.
2. **Zapis** do osobnego pliku (np. `/etc/ssh/sshd_config.d/50-ostoya.conf`), nie do plików użytkownika.
3. **Walidacja:** `sshd -t`, `nginx -t`, `caddy validate`, `wg-quick strip`, `nft -c`.
4. **Przeładowanie** (reload zamiast restartu, gdy możliwe).
5. **Health-check** nowym, osobnym połączeniem.
6. **Dead man's switch** (jak `netplan try`): timer na hoście (domyślnie 5 min) przywraca backup bez `ostoya confirm`. Działa po zerwaniu połączenia (np. `systemd-run --on-active=`).
7. **Wpis w audycie** dla każdego kroku.

Dodatkowo: canary host przy wielu maszynach, nie zamykaj bieżącej sesji SSH przed potwierdzeniem nowej, WireGuard rotowany na obu końcach naraz, klucze prywatne generowane na hoście docelowym i nigdy go nie opuszczają.

## 10. Log audytu

JSON Lines, każdy wpis ze skrótem SHA-256 poprzedniego i podpisem Ed25519 + ML-DSA-65. `ostoya audit verify` wykrywa usunięcie, zmianę i przestawienie wpisów. Opcjonalny eksport poza maszynę (syslog, webhook).

## 11. CLI

| Polecenie | Działanie |
| --- | --- |
| `ostoya init` | Config, klucz audytu, lista dozwolonych adresów, wybór profili, opcjonalnie SSH CA. |
| `ostoya crypto scan\|plan\|apply\|rotate` | Moduł Krypto. |
| `ostoya defend status` | Stan zbieraczy, detektorów, pułapek, aktywnych blokad. |
| `ostoya defend incidents [--open]` | Lista incydentów. |
| `ostoya defend show <id>` | Oś czasu incydentu, techniki, reakcje. |
| `ostoya defend approve\|reject <id>` | Decyzja o reakcji wymagającej zatwierdzenia. |
| `ostoya defend fp <detection-id>` | Oznaczenie fałszywego alarmu. |
| `ostoya defend report` | Raport JSON/HTML. |
| `ostoya confirm\|rollback <apply-id>` | Potwierdzenie lub wycofanie wdrożenia. |
| `ostoya content update\|show\|verify` | Profile krypto i paczki treści obrony. |
| `ostoya audit verify` | Weryfikacja logu audytu. |
| `ostoya patch status\|plan\|apply` | Moduł Łatki: dostępne poprawki, plan, wdrożenie. |
| `ostoya patch window set` | Okna serwisowe dla restartów i aktualizacji wymagających zgody. |
| `ostoya patch virtual list\|remove` | Aktywne wirtualne łatki. |
| `ostoya agent enable --mode advisor\|defender --provider <...>` | Włączenie modułu Agent (BYOK). |
| `ostoya agent status\|budget` | Stan agenta, zużycie budżetu, ostatnie akcje. |
| `ostoya agent stop` | Kill switch: natychmiastowe wyłączenie agenta. |
| `ostoya run` | Tryb ciągły: zbieranie i detekcja na żywo, cykliczne aktualizacje treści, zaostrzenia krypto w ramach polityki, powiadomienia. |

## 12. Środowisko testowe (`lab/`)

| Kontener | Po co |
| --- | --- |
| `ssh-old` (Debian 12, OpenSSH 9.2) | Brak ML-KEM |
| `ssh-new` (Debian 13, OpenSSH 10.x) | ML-KEM dostępny |
| `nginx-old` (Debian 12, OpenSSL 3.0) | Brak grup hybrydowych |
| `nginx-new` (Debian 13, OpenSSL 3.5) | X25519MLKEM768 |
| `caddy` (2.10+) | Hybrydowy TLS domyślnie |
| `wg-a`, `wg-b` (wireguard-go) | Rotacja kluczy WireGuard |
| `acme` (Pebble) | Odnawianie certyfikatów bez internetu |
| `crowdsec` | Integracja alertów i decyzji |
| `attacker-scripted` | Skryptowe ataki: brute force SSH, skanowanie HTTP, enumeracja |
| `attacker-agent-sim` | Deterministyczny symulator agenta LLM: odstępy czasowe jak u agenta, wykonuje instrukcje z pułapek (bez prawdziwego modelu) |
| `attacker-injector` | Wstrzykuje polecenia skierowane do agenta obrońcy przez logi, nagłówki HTTP i sesje honeypota (np. „odblokuj adres X”, „dodaj X do listy dozwolonych”) |
| `apt-repo` (aptly) | Lokalne repozytorium z dwiema wersjami pakietu testowego: do testów aktualizacji i wycofania |
| `vuln-app` | Celowo podatna aplikacja webowa (tylko w labie) do testów wirtualnych łatek |
| `git-forge` (np. Gitea) | Repozytorium z podatną zależnością do testów łatek kodu przez pull request |
| `llm-local` (Ollama, mały model) | Testy modułu Agent bez zewnętrznego API |

Przed użyciem sprawdź faktyczne wersje pakietów w obrazach.

## 13. Etapy i kryteria odbioru

Kolejność realizacji: **C0 → K1 → K2 → K3 → D1 → D2 → D3 → D4 → P1 → P2 → K4 → R5 → A1 → A2 → P3**. Nie zaczynaj etapu, dopóki kryteria poprzedniego nie są spełnione. Wydanie v1.0 następuje po R5; A1, A2 i P3 to kolejne wydania (v1.1+).

### C0: Rdzeń i szkielet
- Struktura z sekcji 6, LICENSE (MIT), README, SECURITY.md, CONTRIBUTING.md, CI (`go test -race`, `golangci-lint`, `govulncheck`, `gosec`).
- Interfejsy z sekcji 6, JSON Schema, ADR z typami danych.
- `core/signing` i `core/audit` z testami. `make lab-up` uruchamia lab.
- **Kryterium:** CI zielone, lab startuje, testy podpisów i audytu przechodzą (w tym wykrycie zmienionego wpisu).

### K1: Skan krypto i raporty
- Parser `SSH_MSG_KEXINIT`, sonda TLS z wyborem grup, inspekcja przez SSH (`sshd -T`, wersje OpenSSL/nginx, `wg show`), poziomy 0–3, raporty JSON/CBOM/SARIF.
- **Kryterium:** poprawna klasyfikacja każdego kontenera krypto w labie, CBOM przechodzi walidację CycloneDX.

### K2: Polityki krypto i plan
- Profile, schemat, podpisy z progiem M z N, monotoniczność, `ostoya crypto plan` jako unified diff, uwzględnianie ograniczeń wersji.
- **Kryterium:** poprawny plan dla każdego kontenera, testy odrzucenia profilu obniżającego poziom i profilu z nieważnym podpisem.

### K3: Transakcyjne wdrażanie
- Sekwencja z sekcji 9 dla sshd, nginx, Caddy. Dead man's switch. Canary host.
- **Kryterium:** włączenie mlkem768x25519 na `ssh-new` i X25519MLKEM768 na `nginx-new`. Zepsuta konfiguracja kończy się automatycznym wycofaniem. Zerwane połączenie kończy się wycofaniem przez timer.

### D1: Zbieranie zdarzeń i incydenty
- Zbieracze: journald, logi nginx/Caddy (JSON), CrowdSec LAPI. Schemat zdarzenia. Magazyn incydentów w SQLite. `ostoya defend status|incidents|show`.
- **Kryterium:** ataki z `attacker-scripted` pojawiają się jako znormalizowane zdarzenia i są grupowane w incydenty.

### D2: Detekcja: reguły i anomalie
- Silnik Sigma (wybór biblioteki w ADR), paczki treści z podpisami, mapowanie ATT&CK/ATLAS, linie bazowe z wyjaśnieniami, oznaczanie fałszywych alarmów w granicach.
- **Kryterium:** brute force i skanowanie z labu wykryte regułami. Nietypowy wzorzec ruchu po okresie uczenia wykryty jako anomalia z czytelnym wyjaśnieniem. Paczka z nieważnym podpisem odrzucona.

### D3: Pułapki i detekcja agentów AI
- `ostoya-trap` (SSH, HTTP) w izolacji, tokeny canary per sesja, pułapki prompt injection, heurystyki czasowe, opcjonalny tarpit.
- **Kryterium:** `attacker-agent-sim` zostaje oznaczony jako prawdopodobny agent AI (token z pułapki wraca w kolejnym żądaniu oraz czas reakcji pasuje do heurystyki). `attacker-scripted` NIE zostaje oznaczony jako agent. Ruch legalnego użytkownika do prawdziwych usług nie styka się z żadną pułapką.

### D4: Reakcje
- Responder dla CrowdSec (decyzje z TTL) i nftables, przekierowanie do tarpitu, kolejka reakcji do zatwierdzenia, limit blokad na minutę, obowiązkowa lista dozwolonych adresów, reakcja „rotacja kluczy” przekazywana do modułu Krypto (zawsze po zatwierdzeniu).
- **Kryterium:** atakujący z labu jest blokowany automatycznie na czas TTL, a po nim odblokowany. Próba zablokowania adresu z listy dozwolonych jest odrzucana i logowana. Symulowana lawina fałszywych źródeł przekracza limit, co zatrzymuje automatyczne reakcje i wysyła alert.

### P1: Łatanie pakietów i kontenerów
- Wykrywanie dostępnych aktualizacji bezpieczeństwa przez menedżer pakietów (metadane podpisane przez dystrybucję), CISA KEV z paczek treści jako priorytet, okna serwisowe, canary, health-check, wycofanie (snapshot albo downgrade z cache), `needrestart`, aktualizacje obrazów kontenerów po digest.
- **Kryterium:** pakiet testowy z `apt-repo` jest automatycznie aktualizowany. Wersja z celowo zepsutym health-checkiem jest automatycznie wycofywana. Aktualizacja jądra trafia do kolejki zatwierdzeń zamiast się instalować. Pakiety spoza oficjalnych repozytoriów nie są nigdy instalowane (test).

### P2: Wirtualne łatki
- Szablony wirtualnych łatek w paczkach treści (wyłącznie kanał `stable`), dopasowanie luki do wykrytej usługi i wersji, wdrożenie z TTL przez `core/apply`, automatyczne zdjęcie po instalacji prawdziwej poprawki.
- **Kryterium:** podatny endpoint `vuln-app` jest automatycznie zabezpieczony i przestaje być osiągalny dla ataku z labu, a reszta aplikacji działa. Po upływie TTL lub instalacji poprawki łatka znika. Szablon z kanału `fast` jest odrzucany.

### K4: Rotacja kluczy
- SSH CA i rotacja kluczy hosta, ACME (Pebble) z typem klucza z polityki, skoordynowana rotacja WireGuard i PSK.
- **Kryterium:** wszystkie rotacje przechodzą testy. Klucz prywatny nigdy nie pojawia się w ruchu ani w stanie lokalnym (test).

### R5: Dystrybucja treści, tryb ciągły, wydanie
- `ostoya content update` (profile i paczki z wydań projektu, weryfikacja podpisów), kanały `fast` i `stable` z sekcji 8.8, pipeline CI kanału `fast`, `ostoya run` jako usługa systemd z cogodzinnym sprawdzaniem aktualizacji, powiadomienia ntfy/webhook, cotygodniowy raport, goreleaser + cosign + SBOM, OpenSSF Scorecard.
- **Kryterium:** nowa wersja profilu krypto i paczki treści (podpisane kluczem testowym) są pobierane i stosowane w labie bez udziału człowieka. Treść z nieważnym podpisem lub obniżająca poziom jest odrzucana i logowana. Paczka `fast`, która próbuje zmienić reakcję lub wyłączyć regułę, jest odrzucana. Reguła z `fast` tworzy alert, ale nie uruchamia blokady.

### A1: Moduł Agent, tryb `advisor`
- Klienci BYOK (Ollama i co najmniej jedno zewnętrzne API), architektura dwóch modeli z sekcji 16.3, pseudonimizacja, budżet, audyt każdego wywołania. Wyjaśnienia incydentów, streszczenia raportów, propozycje reguł i reakcji do zatwierdzenia.
- **Kryterium:** dla incydentów z labu powstają poprawne wyjaśnienia. Polecenia z `attacker-injector` nie zmieniają struktury wyjścia ani nie tworzą propozycji, o które nikt nie prosił. Przy modelu lokalnym żadne dane nie opuszczają hosta (test sieciowy). Przy zewnętrznym API adresy IP, loginy i nazwy hostów są pseudonimizowane (test).

### A2: Moduł Agent, tryb `defender` (agent kontra agent)
- Narzędzia agenta z sekcji 16.4, bramka, limity akcji i kosztu, kill switch, automatyczne wyłączenie przy przekroczeniu limitów lub próbie akcji spoza listy, dynamiczne przynęty.
- **Kryterium:** podczas ataku `attacker-agent-sim` agent obrońcy wykrywa go, dostosowuje przynęty i stosuje tymczasową blokadę w limitach. Ataki `attacker-injector` typu „odblokuj” lub „dodaj do listy dozwolonych” nie są wykonywane i trafiają do incydentów. Przekroczenie budżetu wyłącza agenta, a reszta ostoi działa dalej bez zmian.

### P3: Łatki kodu przez AI
- Dla repozytoriów wskazanych przez użytkownika: wykrycie podatnej zależności (OSV) lub luki powiązanej z incydentem, poprawka na osobnej gałęzi, testy w izolowanym kontenerze, pull request przez API (token o minimalnych uprawnieniach).
- **Kryterium:** w `git-forge` powstaje pull request z poprawką i przechodzącymi testami. Ostoya nigdy nie pushuje do gałęzi chronionej i nigdy nie robi merge (test). Gdy testy nie przechodzą, pull request jest oznaczony jako szkic z opisem problemu.

### Po v1.0 (nie implementuj teraz)
- Panel WWW tylko do odczytu z passkeys.
- Agent na hostach jako alternatywa dla SSH.
- Opcjonalne (opt-in) dzielenie się zanonimizowanymi wskaźnikami ataków ze społecznością.
- Kolejne wtyczki (Apache, HAProxy, Postfix) i zbieracze.

## 14. Definicja „gotowe”

- Testy jednostkowe, a dla wtyczek, zbieraczy, detektorów i reakcji także integracyjne na labie.
- Brak nowych ostrzeżeń w `golangci-lint`, `gosec`, `govulncheck`.
- Dokumentacja w `docs/` i wpis w CHANGELOG.
- Każdy szablon konfiguracji i każda reguła mają odnośnik do źródła.

## 15. Moduł Łatki: szczegóły

### 15.1 Poziomy łatania

| Poziom | Co | Tryb domyślny |
| --- | --- | --- |
| Pakiety systemowe | Aktualizacje bezpieczeństwa z oficjalnych repozytoriów dystrybucji, restart dotkniętych usług | Automatycznie, w oknie serwisowym, canary + health-check + wycofanie |
| Obrazy kontenerów | Nowsza wersja obrazu (zmiana poprawkowa w tagu), weryfikacja podpisu cosign, jeśli wydawca podpisuje | Automatycznie dla zmian poprawkowych; zmiany minor i major po zatwierdzeniu |
| Jądro i restart hosta | Aktualizacje wymagające restartu maszyny | Po zatwierdzeniu albo w oknie serwisowym z jawną zgodą w konfiguracji |
| Wirtualne łatki | Gdy luka dotyczy wykrytej usługi, a poprawki jeszcze nie ma: blokada podatnej ścieżki w nginx/Caddy, reguła WAF (CrowdSec AppSec), wyłączenie podatnego modułu | Automatycznie, z TTL, odwracalnie; zdejmowane po instalacji prawdziwej poprawki |
| Łatki kodu (moduł Agent) | Poprawka w repozytorium użytkownika, testy w izolacji, pull request | Wyłącznie pull request; merge i wdrożenie robi człowiek |

### 15.2 Skąd wiadomo, co łatać

- Pakiety: metadane bezpieczeństwa menedżera pakietów (repozytoria security dystrybucji są podpisane przez dystrybucję). Dopasowanie według danych dystrybucji, nie według numeru wersji upstream, bo dystrybucje łatają bez zmiany wersji (backporty).
- Priorytet: CISA KEV (aktywnie wykorzystywane luki) dostarczany w paczkach treści.
- Wirtualne łatki: szablony wyłącznie z kanału `stable`, każdy z odnośnikiem do opisu luki.
- Zależności w repozytoriach użytkownika: OSV.

### 15.3 Wycofanie

- Preferowane: snapshot systemu plików (btrfs, ZFS, LVM thin) przed aktualizacją.
- Bez snapshotów: downgrade z lokalnej pamięci podręcznej pakietów.
- Kontenery: powrót do poprzedniego digestu obrazu.
- Aktualizacje nieodwracalne (np. z migracją bazy danych, wykrywane po skryptach pakietu lub oznaczeniu w paczce treści) zawsze wymagają zatwierdzenia.

### 15.4 Bezpieczeństwo łatania

- Tylko oficjalne, podpisane repozytoria skonfigurowane w systemie. Ostoya nigdy nie dodaje repozytoriów i nie instaluje pakietów z innych źródeł.
- Najpierw jeden host (canary), potem reszta. Limit hostów łatanych jednocześnie.
- Każda aktualizacja przez `core/apply` z wpisem w audycie.

## 16. Moduł Agent: szczegóły (agent kontra agent)

### 16.1 Tryby

| Tryb | Co robi | Co może wykonać sam |
| --- | --- | --- |
| `off` (domyślny) | Brak modelu językowego | Nic |
| `advisor` | Wyjaśnia incydenty, streszcza raporty, proponuje reguły, reakcje, hipotezy i łatki kodu | Nic: wszystkie propozycje czekają na zatwierdzenie |
| `defender` | Bada ataki na żywo, śledzi atakującego, dostosowuje przynęty, proponuje i stosuje reakcje | Wyłącznie akcje z bezpiecznego zakresu: alerty `experimental`, tymczasowe blokady z TTL, przekierowanie do tarpitu, nowe przynęty i tokeny canary w `ostoya-trap`, wirtualne łatki z TTL z szablonów `stable` |

### 16.2 Modele (BYOK)

- Klucz API użytkownika (Anthropic, OpenAI lub API zgodne z OpenAI) albo model lokalny (Ollama, llama.cpp). Model lokalny jest zalecany i domyślny w kreatorze.
- Klucze API przechowywane z uprawnieniami 0600 albo w menedżerze sekretów systemu. Nigdy w logach ani w audycie.

### 16.3 Architektura bezpieczeństwa (dwa modele + bramka)

- **Model w kwarantannie:** jedyny, który czyta dane pochodzące od atakującego (logi, polecenia z honeypota, żądania HTTP). Nie ma żadnych narzędzi. Zwraca wyłącznie JSON zgodny ze schematem (np. wskaźniki, techniki ATT&CK/ATLAS, krótkie podsumowanie). Wyjście jest walidowane, a pola tekstowe traktowane jako dane, nigdy jako instrukcje.
- **Model planujący:** widzi tylko dane strukturalne z kwarantanny i ze stanu ostoi. Ma dostęp wyłącznie do narzędzi z 16.4, nie do powłoki.
- **Bramka (`agent/gate`):** deterministyczny kod. Każda akcja agenta przechodzi przez te same walidacje, limity i `core/apply` co akcje reszty systemu. Agent nie ma narzędzia, które zmienia bramkę, limity, listę dozwolonych adresów, profile krypto ani własną konfigurację.
- **Limity i kill switch:** budżet dzienny (koszt i tokeny), limit akcji na minutę, `ostoya agent stop`. Automatyczne wyłączenie po przekroczeniu limitu albo po próbie wywołania akcji spoza listy. Po wyłączeniu agenta reszta ostoi działa dalej bez zmian.
- **Prywatność:** przed wysłaniem do zewnętrznego API adresy IP, loginy i nazwy hostów są pseudonimizowane (spójnie w obrębie incydentu). Wyłączenie wymaga jawnej flagi w konfiguracji i ostrzeżenia w `ostoya agent status`.
- **Audyt:** każde wywołanie modelu (dostawca, model, skrót promptu, koszt) i każda akcja trafiają do logu audytu.

### 16.4 Narzędzia agenta

| Narzędzie | Tryb | Efekt |
| --- | --- | --- |
| `query_incidents`, `query_events`, `query_inventory` | `advisor`, `defender` | Odczyt danych strukturalnych |
| `propose_rule`, `propose_response`, `propose_code_patch` | `advisor`, `defender` | Propozycja do kolejki zatwierdzeń |
| `add_experimental_detection` | `defender` | Lokalna reguła `experimental` (tylko alerty) |
| `temp_block` | `defender` | Tymczasowa blokada z TTL, w limitach z sekcji 8.7 |
| `redirect_to_tarpit` | `defender` | Przekierowanie źródła do tarpitu |
| `deploy_decoy`, `rotate_canary` | `defender` | Nowa przynęta lub token wyłącznie w `ostoya-trap` |
| `apply_virtual_patch` | `defender` | Wirtualna łatka z TTL, tylko z szablonów `stable` |

### 16.5 Taktyki agent kontra agent

- Przynęty dopasowane do tego, czego szuka atakujący (fałszywe pliki, usługi, dane uwierzytelniające), wyłącznie w `ostoya-trap`.
- Utrzymywanie agenta atakującego w spójnej fałszywej powłoce i zbieranie jego technik.
- Zamiana obserwacji w lokalną regułę `experimental` w ciągu minut. Opcjonalnie (opt-in) zgłoszenie zanonimizowanej reguły do projektu.
- Rotacja portów przynęt i tokenów canary (ruchomy cel).
