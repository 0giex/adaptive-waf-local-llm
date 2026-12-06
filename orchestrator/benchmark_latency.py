import json
import time
import statistics
import subprocess
import concurrent.futures
import requests

TARGET = "http://127.0.0.1:8080/ping?host=127.0.0.1"
RULES_PATH = "../waf/learned_rules.conf"
TOTAL_REQ = 2000
CONCURRENCY = 20

# Ambil aturan terbaik dari hasil cg (atau fallback ke pp)
cg_data = json.load(open("../results/cmdi_cg.json"))
pp_data = json.load(open("../results/cmdi_pp.json"))
active_rules = cg_data["accepted_rules"] if cg_data["accepted_rules"] else pp_data["accepted_rules"]

def apply_rules(rule_list: list[str]):
    content = "# Benchmark Rules\n" + "\n".join(rule_list) + "\n"
    with open(RULES_PATH, "w", encoding="utf-8") as f:
        f.write(content)
    subprocess.run(["docker", "exec", "modsec-waf-proxy", "apachectl", "graceful"], capture_output=True)
    time.sleep(1)

def measure(label: str):
    session = requests.Session()
    for _ in range(100):  # warm-up
        session.get(TARGET, timeout=5)

    def _hit(_):
        t0 = time.perf_counter()
        session.get(TARGET, timeout=5)
        return (time.perf_counter() - t0) * 1000.0

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
        latencies = sorted(ex.map(_hit, range(TOTAL_REQ)))
    elapsed = time.perf_counter() - t_start

    p50 = statistics.median(latencies)
    p95 = latencies[int(0.95 * TOTAL_REQ)]
    rps = TOTAL_REQ / elapsed
    print(f"[{label}] Rules: {len(rule_list_current):2d} | p50: {p50:.2f} ms | p95: {p95:.2f} ms | Throughput: {rps:.2f} req/s")

# 1. Ukur Baseline (CRS-Only)
rule_list_current = []
apply_rules([])
measure("CRS-Only Baseline  ")

# 2. Ukur Hardened (CRS + Learned Rules)
rule_list_current = active_rules
apply_rules(active_rules)
measure("CRS + Learned Rules")
