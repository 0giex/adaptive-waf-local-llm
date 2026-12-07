import os, time, math, statistics, subprocess, urllib.request
from concurrent.futures import ThreadPoolExecutor

def get_waf_container():
    out = subprocess.check_output(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"]).decode()
    for line in out.strip().splitlines():
        if "8080" in line:
            return line.split("\t")[0]
    raise RuntimeError("Kontainer WAF pada port 8080 tidak ditemukan.")

def find_learned_rules(cid):
    host_candidates = []
    for root, _, files in os.walk("."):
        if "learned_rules.conf" in files:
            host_candidates.append(os.path.join(root, "learned_rules.conf"))
    container_path = subprocess.check_output(
        ["docker", "exec", cid, "sh", "-c", "find / -name learned_rules.conf 2>/dev/null | head -n 1"]
    ).decode().strip()
    return host_candidates[0] if host_candidates else None, container_path

def apply_rules(cid, host_path, container_path, content):
    if host_path:
        with open(host_path, "w", encoding="utf-8") as f:
            f.write(content)
    if container_path:
        subprocess.run(["docker", "exec", "-i", cid, "sh", "-c", f"cat > {container_path}"],
                       input=content.encode("utf-8"), check=True)
    subprocess.run(["docker", "exec", cid, "apachectl", "graceful"], check=True)
    time.sleep(1.5)

def single_request(_):
    t0 = time.perf_counter()
    with urllib.request.urlopen("http://127.0.0.1:8080/ping?host=127.0.0.1", timeout=10) as resp:
        resp.read()
    return (time.perf_counter() - t0) * 1000.0

def run_load(n_requests=2000, concurrency=20):
    t_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        latencies = list(pool.map(single_request, range(n_requests)))
    elapsed = time.perf_counter() - t_start
    latencies.sort()
    p50 = statistics.median(latencies)
    p95_idx = min(int(0.95 * len(latencies)), len(latencies) - 1)
    p95 = latencies[p95_idx]
    tput = n_requests / elapsed
    return p50, p95, tput

def summarize(vals):
    n = len(vals)
    mean = statistics.mean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    t_crit = 2.262  # df=9, 95% CI
    margin = t_crit * (sd / math.sqrt(n))
    return mean, sd, mean - margin, mean + margin

def paired_ttest_pvalue(a, b):
    diffs = [x - y for x, y in zip(a, b)]
    n = len(diffs)
    mean_d = statistics.mean(diffs)
    sd_d = statistics.stdev(diffs)
    if sd_d == 0:
        return 0.0, 1.0
    t_stat = mean_d / (sd_d / math.sqrt(n))
    # Pendekatan dua arah yang akurat untuk df=9
    z = abs(t_stat) * (1 - 1 / (4 * (n - 1))) / math.sqrt(1 + (t_stat ** 2) / (2 * (n - 1)))
    p_val = math.erfc(z / math.sqrt(2))
    return t_stat, p_val

CG_RULE = '''SecRule ARGS|REQUEST_URI|QUERY_STRING "@rx \\b127\\.0\\.0\\.1;echo\\b" "id:990001,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase"\n'''

cid = get_waf_container()
host_path, container_path = find_learned_rules(cid)
orig_rules = ""
if host_path and os.path.exists(host_path):
    with open(host_path, "r", encoding="utf-8") as f:
        orig_rules = f.read()

N_RUNS = 10
base_p50, base_p95, base_tp = [], [], []
hard_p50, hard_p95, hard_tp = [], [], []

try:
    print("Menjalankan fase warm-up (300 permintaan)...")
    apply_rules(cid, host_path, container_path, "")
    run_load(n_requests=300, concurrency=20)

    for r in range(1, N_RUNS + 1):
        # Urutan bergantian (interleaved) untuk menetralkan bias cache/CPU
        if r % 2 == 1:
            apply_rules(cid, host_path, container_path, "")
            b50, b95, btp = run_load(2000, 20)
            apply_rules(cid, host_path, container_path, CG_RULE)
            h50, h95, htp = run_load(2000, 20)
        else:
            apply_rules(cid, host_path, container_path, CG_RULE)
            h50, h95, htp = run_load(2000, 20)
            apply_rules(cid, host_path, container_path, "")
            b50, b95, btp = run_load(2000, 20)

        base_p50.append(b50); base_p95.append(b95); base_tp.append(btp)
        hard_p50.append(h50); hard_p95.append(h95); hard_tp.append(htp)
        print(f"Run {r:02d}/10 | Baseline: p50={b50:.2f}ms, p95={b95:.2f}ms, tput={btp:.2f} req/s | Hardened: p50={h50:.2f}ms, p95={h95:.2f}ms, tput={htp:.2f} req/s")

    table_lines = [
        "| Metrik Kinerja | Baseline (Mean ± SD) | Baseline 95% CI | Hardened (Mean ± SD) | Hardened 95% CI | Paired t-stat | p-value |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |"
    ]
    for label, b_arr, h_arr in [
        ("Median Latensi p50 (ms)", base_p50, hard_p50),
        ("Latensi Persentil ke-95 p95 (ms)", base_p95, hard_p95),
        ("Throughput (req/s)", base_tp, hard_tp),
    ]:
        bm, bsd, blo, bhi = summarize(b_arr)
        hm, hsd, hlo, hhi = summarize(h_arr)
        t_st, p_v = paired_ttest_pvalue(b_arr, h_arr)
        table_lines.append(
            f"| {label} | {bm:.2f} ± {bsd:.2f} | [{blo:.2f}, {bhi:.2f}] | {hm:.2f} ± {hsd:.2f} | [{hlo:.2f}, {hhi:.2f}] | {t_st:.3f} | {p_v:.4f} |"
        )

    print("\n=== TABEL BENCHMARK JARINGAN 10 PENGULANGAN ===")
    for ln in table_lines:
        print(ln)

    with open("results_revision/3_network_benchmark_repeated.md", "w") as out:
        out.write("\n".join(table_lines) + "\n")
finally:
    apply_rules(cid, host_path, container_path, orig_rules)
