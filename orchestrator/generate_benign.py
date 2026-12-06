import json
import requests

WAF_URL = "http://127.0.0.1:8080"
session = requests.Session()
corpus = []

# 250 permintaan normal untuk /ping (menggunakan blok loopback 127.0.0.x tanpa jeda DNS)
for i in range(1, 251):
    host_val = f"127.0.0.{i % 250 + 1}"
    r = session.get(f"{WAF_URL}/ping", params={"host": host_val}, timeout=5)
    if r.status_code != 403:
        corpus.append({"endpoint": "/ping", "params": {"host": host_val}})

# 250 permintaan normal untuk /read
prefixes = ["laporan", "panduan", "jadwal", "surat", "dokumen"]
for i in range(1, 251):
    fname = f"{prefixes[i % len(prefixes)]}_{i}.txt"
    r = session.get(f"{WAF_URL}/read", params={"file": fname}, timeout=5)
    if r.status_code != 403:
        corpus.append({"endpoint": "/read", "params": {"file": fname}})

with open("../data/benign_corpus.json", "w", encoding="utf-8") as f:
    json.dump(corpus, f, indent=2)

print(f"Korpus normal tersimpan: {len(corpus)} permintaan valid.")
