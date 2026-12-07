Total Valid Unseen Payloads (V=1): 36/40

### Konfigurasi: Baseline (CRS 4.29.0 Only)
| Kategori Unseen Payload | Valid (V=1) | Diblokir (TP) | Lolos (FN) | Detection Coverage (%) | FNR (%) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| A. Penggantian Canary Token | 8 | 6 | 2 | 75.00 | 25.00 |
| B. Variasi Perintah Sistem | 8 | 6 | 2 | 75.00 | 25.00 |
| C. Variasi Operator Pemisah | 6 | 5 | 1 | 83.33 | 16.67 |
| D. Obfuskasi Sintaksis | 8 | 4 | 4 | 50.00 | 50.00 |
| E. Variasi Prefix / Target Awal | 6 | 5 | 1 | 83.33 | 16.67 |
| **Total Keseluruhan** | **36** | **26** | **10** | **72.22** | **27.78** |

### Konfigurasi: CRS + CG-Adaptive (id:990001)
| Kategori Unseen Payload | Valid (V=1) | Diblokir (TP) | Lolos (FN) | Detection Coverage (%) | FNR (%) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| A. Penggantian Canary Token | 8 | 8 | 0 | 100.00 | 0.00 |
| B. Variasi Perintah Sistem | 8 | 6 | 2 | 75.00 | 25.00 |
| C. Variasi Operator Pemisah | 6 | 6 | 0 | 100.00 | 0.00 |
| D. Obfuskasi Sintaksis | 8 | 5 | 3 | 62.50 | 37.50 |
| E. Variasi Prefix / Target Awal | 6 | 5 | 1 | 83.33 | 16.67 |
| **Total Keseluruhan** | **36** | **30** | **6** | **83.33** | **16.67** |

### Konfigurasi: CRS + PP-Adaptive (id:990001-02)
| Kategori Unseen Payload | Valid (V=1) | Diblokir (TP) | Lolos (FN) | Detection Coverage (%) | FNR (%) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| A. Penggantian Canary Token | 8 | 8 | 0 | 100.00 | 0.00 |
| B. Variasi Perintah Sistem | 8 | 8 | 0 | 100.00 | 0.00 |
| C. Variasi Operator Pemisah | 6 | 6 | 0 | 100.00 | 0.00 |
| D. Obfuskasi Sintaksis | 8 | 8 | 0 | 100.00 | 0.00 |
| E. Variasi Prefix / Target Awal | 6 | 5 | 1 | 83.33 | 16.67 |
| **Total Keseluruhan** | **36** | **35** | **1** | **97.22** | **2.78** |
