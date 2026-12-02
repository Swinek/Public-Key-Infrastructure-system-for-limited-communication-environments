# Podsumowanie pomiarów

Pomiar 1 – w działającym systemie (kontenery `client_N`), pomiary 2 i 3 – w kontenerze testowym
(`docker compose --profile test run --rm tests ...`).

## 1. Bajty jednego zestawienia łącza: wersje PKI w hello

Pomiar 2026-12-02: `client.sh link down 2 3` → `link up 2 3`, oba węzły z tą samą CRL (nr 163, 114 odwołanych)
i tymi samymi certyfikatami węzłów. Suma rekordów `transfers.jsonl` od chwili `link up` – każdy obiekt liczony
raz (`wire_bytes` u pobierającego; announce i `crl_ack` u nadawcy). `wire` = żądanie + odpowiedź HTTP z nagłówkami,
bez narzutu TCP/IP; hello i hello-ack to datagramy UDP (bez nagłówków UDP/IP).

- **Przed:** hello zawiera tylko `t, id, name, port, wan`; każda strona pobiera `GET /pki/summary`, porównuje numer
  CRL i potwierdza wersję (`crl_ack`).
- **Po:** hello zawiera dodatkowo numer CRL (`crl`) i 16-znakowy skrót SHA-256 listy certyfikatów węzłów (`nc`);
  przy zgodnych wersjach summary i ACK są pomijane (`pki_sync.up_to_date`).

| Element | Przed [B] | Po [B] |
| :-- | --: | --: |
| hello + hello-ack (UDP) | 77 + 81 | 111 + 115 |
| `GET /pki/summary` (2×, w każdą stronę) | 2 178 | 0 (pominięte, 2 × 806 B oszczędności) |
| `crl_ack` (2×) | 712 | 0 |
| `saf_offer` (2×) | 826 | 826 |
| **Razem** | **3 874** | **1 052** (−73 %) |

Hello wydłużyło się o 34 B na pakiet. Przy różnych wersjach (nowsza CRL lub inne certyfikaty węzłów u sąsiada)
summary jest pobierane jak dotąd. Rozmiar summary rośnie z liczbą węzłów i dostępnych aktualizacji CRL, więc
oszczędność w większej sieci będzie większa.

## 2. Podpis RSA a ECDSA P-256

Źródło: `benchmarks/signature_bench.py`, wyniki `2026-11-01_230922_summary.csv` (mediana z 5 przebiegów po 2 s,
`openssl speed`, jeden wątek; rozmiar podpisu ECDSA z 2000 próbek).

| Algorytm | Bezpieczeństwo [bit] | Klucz publiczny DER [B] | Podpis [B] | Podpisów/s | Weryfikacji/s |
| :-- | --: | --: | --: | --: | --: |
| RSA-2048 | 112 | 294 | 256 | 1 872 | 63 091 |
| RSA-3072 | 128 | 422 | 384 | 640 | 31 942 |
| ECDSA P-256 | 128 | 91 | 69–72 | 55 527 | 18 492 |

Zakresy min.–maks. z przebiegów: `2026-11-01_230922_summary.csv`, każdy przebieg: `2026-11-01_230922_speed_raw.csv`.

Środowisko (`2026-11-01_230922_env.txt`): AMD Ryzen 7 7730U, OpenSSL 3.5.7, cryptography 50.0.2, Python 3.11.17.
Szybkość zależy od sprzętu, rozmiary nie.

## 3. Rozmiar CRL: DER a DER + zlib

Źródło: `scripts/measure_crl_compression.py`, wynik `crl_compression.csv` (2026-12-02). CRL podpisana ECDSA P-256
+ SHA-256, losowe 63-bitowe numery seryjne, `CRLNumber` i `AuthorityKeyIdentifier`, bez ruchu sieciowego.

| Odwołanych | DER [B] | zlib [B] | Wybrany [B] | Oszczędność [B] | Oszczędność [%] |
| --: | --: | --: | --: | --: | --: |
| 0 | 209 | 196 | 196 | 13 | 6,22 |
| 1 | 237 | 211 | 211 | 26 | 10,97 |
| 10 | 482 | 308 | 308 | 174 | 36,10 |
| 100 | 2 913 | 1 133 | 1 133 | 1 780 | 61,11 |
| 1000 | 27 211 | 9 567 | 9 567 | 17 644 | 64,84 |

Uwaga (sekcja 3): wszystkie wpisy mają tę samą datę odwołania, co sprzyja kompresji – przy rzeczywistych datach oszczędność
będzie mniejsza. Klucz i numery seryjne są losowane przy każdym uruchomieniu (różnice kilku bajtów).

## 4. DER a PEM

Odczyt 2026-12-02 z API CA (`GET /api/pki/ca`, `GET /api/pki/crl`: pola `size_der`, `size_pem`), pojedynczy pomiar
w działającym systemie.

| Obiekt | DER [B] | PEM [B] | PEM względem DER | DER względem PEM |
| :-- | --: | --: | --: | --: |
| Root CA | 447 | 660 | +48 % | −32 % |
| CRL nr 163 (114 odwołanych) | 3 338 | 4 570 | +37 % | −27 % |

PEM to DER w base64 (+33 %, czyli DER jest o 25 % mniejszy) plus nagłówki `-----BEGIN/END …-----` i znaki nowej
linii co 64 znaki. Nagłówki mają stały rozmiar, więc przy małych obiektach narzut procentowy jest większy.
Dlatego na łączach WAN i P2P obiekty PKI są przesyłane w DER.
