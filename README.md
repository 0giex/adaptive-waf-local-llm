# Adaptive WAF Hardening via Closed-Loop Local LLM

Testbed dan orkestrator eksperimen untuk evaluasi kerentanan *Web Application Firewall* (Apache ModSecurity + OWASP CRS 4.29.0) serta sintesis aturan pertahanan adaptif berbasis siklus tertutup menggunakan *Local Large Language Model* (`qwen2.5-coder:7b` via Ollama).

## Struktur Direktori
- `docker-compose.yml` — Konfigurasi kontainer *reverse proxy* ModSecurity OWASP CRS dan layanan target.
- `target_app/` — Aplikasi target API Python Flask terkontrol untuk pengujian *OS Command Injection* (`/ping`) dan *Path Traversal* (`/read`).
- `waf/learned_rules.conf` — Direktif `SecRule` dinamis hasil sintesis model lokal.
- `orchestrator/` — Skrip otomatisasi serangan, validasi eksekusi dua tahap, pengelompokan DBSCAN (*Levenshtein*), gerbang penerimaan (*admission gate*), *multi-run*, dan *benchmark* latensi HTTP.
- `data/` — Korpus 500 permintaan HTTP normal untuk validasi *False Positive Rate*.
- `results/` — Log eksperimen JSON (`baseline`, `pp`, `cg`, `multirun`) dan grafik evaluasi resolusi 300 DPI.

## Catatan Penggunaan
Seluruh skrip dalam repositori ini dirancang khusus untuk penelitian keamanan siber defensif dan pengujian *benchmark* pada lingkungan *sandbox* terisolasi.
