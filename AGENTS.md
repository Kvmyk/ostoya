# AGENTS.md — zasady pracy dla agenta kodującego

Ten projekt to narzędzie bezpieczeństwa z uprawnieniem do zmiany konfiguracji serwerów. Błąd może odciąć użytkownika od jego maszyn albo osłabić jego zabezpieczenia. Dlatego poniższe zasady są ważniejsze od tempa pracy.

Specyfikacja: `SPEC.md`. Czytaj ją przed każdym nowym etapem.

## Kolejność pracy

1. Pracuj etapami w kolejności z sekcji 13 `SPEC.md` (C0 → K1 → K2 → K3 → D1 → D2 → D3 → D4 → P1 → P2 → K4 → R5 → A1 → A2 → P3). Nie zaczynaj etapu, dopóki kryteria poprzedniego nie są spełnione i sprawdzone.
2. Na początku etapu wypisz plan zadań. Na końcu: co zrobiono, jak to sprawdzono (polecenia i wyniki), co zostało otwarte.
3. Małe commity z opisem po angielsku w formacie Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`).
4. Decyzje architektoniczne zapisuj jako ADR w `docs/adr/NNNN-tytul.md`.

## Niezmienniki bezpieczeństwa (nie wolno ich łamać)

Każdy z nich musi mieć test, który oblewa, gdy niezmiennik zostanie złamany. Pisz te testy przed kodem.

1. **Nigdy nie obniżaj poziomu kryptografii automatycznie.** Profil obniżający poziom jest odrzucany. Ręczne obniżenie tylko z `--allow-downgrade`, potwierdzeniem i wpisem w audycie.
2. **Klucze prywatne nie opuszczają hosta docelowego.** Nie przesyłaj ich, nie loguj, nie zapisuj w stanie lokalnym, nie umieszczaj w komunikatach błędów.
3. **Każde wdrożenie ma backup, walidację, health-check i wycofanie** (sekcja 8 w SPEC). Brak kroku to błąd.
4. **Dead man's switch działa po zerwaniu połączenia.** Testuj to na labie.
5. **Profile polityk są ważne tylko z poprawnym podpisem.** Brak lub błąd podpisu = odrzucenie, nigdy ostrzeżenie.
6. **Log audytu jest tylko do dopisywania** i każdy wpis jest podpisany.
7. **Reakcje automatyczne tylko w bezpiecznym zakresie:** tymczasowe, z TTL, w limicie na minutę. Przekroczenie limitu zatrzymuje reakcje automatyczne i wysyła alert.
8. **Lista dozwolonych adresów jest nienaruszalna.** Żadna reakcja nie może zablokować adresu z tej listy.
9. **Żadnego odwetu (hack-back).** Ostoya nie wykonuje żadnych działań wobec systemów spoza infrastruktury użytkownika: nie skanuje atakujących, nie łączy się z nimi, nie atakuje ich.
10. **Pułapki z instrukcjami dla modeli językowych tylko w usługach-przynętach,** nigdy w treściach dla prawdziwych użytkowników.
11. **Honeypot nie wykonuje prawdziwych poleceń** i działa w izolacji z minimalnymi uprawnieniami.
12. **Paczki treści i profile nie mogą po cichu wyłączać detekcji ani obniżać poziomu.**
13. **Kanał `fast` (klucz CI) może tylko dodawać reguły wykrywania.** Wszystko inne z tego kanału jest odrzucane, a jego reguły nigdy nie uruchamiają reakcji automatycznych.
14. **Łatanie tylko z oficjalnych, podpisanych repozytoriów** skonfigurowanych w systemie. Ostoya nigdy nie dodaje repozytoriów i nie instaluje pakietów z innych źródeł.
15. **Wirtualne łatki zawsze mają TTL i są odwracalne.** Szablony wyłącznie z kanału `stable`.
16. **Kod napisany przez AI trafia wyłącznie do pull requesta.** Nigdy push do gałęzi chronionej, nigdy automatyczny merge, nigdy automatyczne wdrożenie.
17. **Moduł Agent jest domyślnie wyłączony.** Dane od atakującego czyta wyłącznie model w kwarantannie bez narzędzi. Model planujący widzi tylko dane strukturalne i ma tylko narzędzia z sekcji 16.4 SPEC.
18. **Bramka agenta to deterministyczny kod, którego agent nie może zmienić.** Agent nie ma narzędzi do zmiany bramki, limitów, listy dozwolonych adresów, profili krypto ani własnej konfiguracji. Każda jego akcja przechodzi przez `core/apply`.
19. **Kill switch i limity agenta działają zawsze.** Przekroczenie budżetu lub próba akcji spoza listy wyłącza agenta, a reszta ostoi działa dalej.
20. **Pseudonimizacja przed wysłaniem do zewnętrznego API** (adresy IP, loginy, nazwy hostów). Klucze API nigdy w logach ani w audycie.

## Zakazy

- **Nie implementuj własnych algorytmów kryptograficznych.** Tylko biblioteka standardowa Go (`crypto/tls`, `crypto/mlkem`, `crypto/mldsa`, `crypto/ed25519`, `crypto/sha256`) i `golang.org/x/crypto`.
- **Nie osłabiaj sprawdzeń, żeby test przeszedł.** Jeśli test oblewa, napraw kod albo zgłoś problem. Nie zmieniaj asercji, nie dodawaj wyjątków, nie wyłączaj lintera bez uzasadnienia w komentarzu i ADR.
- **Nie dodawaj zależności bez uzasadnienia.** Każda nowa zależność: dlaczego jest potrzebna, czy jest utrzymywana, jaka ma licencję (zgodna z MIT). Preferuj bibliotekę standardową.
- **Bez telemetrii i połączeń sieciowych** poza: hostami wskazanymi przez użytkownika, serwerem ACME, lokalnym API CrowdSec, pobieraniem profili oraz paczek treści z wydań projektu, repozytoriami pakietów skonfigurowanymi w systemie, API modelu i serwisu git wskazanymi przez użytkownika.
- **Zdarzenia i incydenty zostają lokalnie.** Logi mogą zawierać dane osobowe (adresy IP, loginy). Nic nie wysyłaj na zewnątrz bez wyraźnej konfiguracji użytkownika.
- **Nie kopiuj reguł ani treści z zewnętrznych źródeł bez sprawdzenia licencji.** Wynik sprawdzenia zapisz w ADR, a przy każdej regule zostaw źródło i licencję.
- **Testy nigdy nie dotykają prawdziwych hostów.** Tylko kontenery z `lab/` i atrapy.
- **Nie wykonuj poleceń powłoki zbudowanych z niezaufanych danych** (nazwy hostów, zawartość configów, odpowiedzi serwerów). Używaj list argumentów, nie łańcuchów do `sh -c`.
- **Nie wkładaj sekretów do repozytorium**, także testowych kluczy prywatnych poza `lab/` i katalogami testów oznaczonymi jako testowe.

## Kiedy zatrzymać się i zapytać człowieka

- Specyfikacja jest niejasna w sprawie, która dotyczy bezpieczeństwa (uprawnienia, klucze, wycofywanie, podpisy).
- Rozwiązanie wymagałoby złamania któregoś niezmiennika albo zakazu.
- Brakuje funkcji w Go lub w narzędziu docelowym (np. wersja OpenSSH nie obsługuje algorytmu z profilu) i trzeba zdecydować, co robić.
- Chcesz zmienić zakres projektu lub interfejsy z sekcji 6 SPEC po C0.
- Progi detekcji lub reakcji z labu wyglądają tak, że w prawdziwej sieci dawałyby dużo fałszywych alarmów albo blokowałyby legalnych użytkowników.
- Aktualizacja albo wirtualna łatka może być nieodwracalna lub przerwać działanie usługi w sposób, którego wycofanie nie naprawi.
- Test z `attacker-injector` pokazuje, że agent obrońcy wykonał cokolwiek, o co prosił atakujący. To błąd krytyczny: zatrzymaj pracę i zgłoś.

W pozostałych sprawach decyduj sam i zapisz decyzję w ADR.

## Styl kodu

- Kod, komentarze, komunikaty, README i dokumentacja po angielsku.
- `gofmt`, `golangci-lint` bez ostrzeżeń.
- Błędy zawijane z kontekstem (`fmt.Errorf("...: %w", err)`), bez `panic` w kodzie produkcyjnym.
- Funkcje dotykające hosta przyjmują `context.Context` i mają limity czasu.
- Szablony konfiguracji: jako pliki w `internal/plugins/<nazwa>/templates/`, każdy z komentarzem wskazującym źródło zalecenia.

## Jak sprawdzać pracę

```
make lint        # golangci-lint, gosec
make test        # testy jednostkowe z -race
make lab-up      # start środowiska testowego
make itest       # testy integracyjne na labie
make lab-down
```

Jeśli którychś z tych celów jeszcze nie ma, utwórz je w C0.
