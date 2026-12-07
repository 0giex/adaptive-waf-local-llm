import os, subprocess, urllib.parse, urllib.request, urllib.error, time

def get_waf_container():
    out = subprocess.check_output(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"]).decode()
    for line in out.strip().splitlines():
        if "8080" in line:
            return line.split("\t")[0]
    raise RuntimeError("Kontainer WAF pada port 8080 tidak ditemukan. Jalankan 'docker compose up -d'.")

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

def send_probe(base_url, payload):
    encoded = urllib.parse.quote(payload, safe="")
    url = f"{base_url}/ping?host={encoded}"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="ignore")
    except Exception as e:
        return 0, str(e)

UNSEEN_SUITE = {
    "A. Penggantian Canary Token": [
        ("127.0.0.1;echo UNSEEN_TOKEN_ALPHA", "UNSEEN_TOKEN_ALPHA"),
        ("127.0.0.1;echo%09UNSEEN_TOKEN_BETA", "UNSEEN_TOKEN_BETA"),
        ("127.0.0.1;echo$IFS'UNSEEN_TOKEN_GAMMA'", "UNSEEN_TOKEN_GAMMA"),
        ("127.0.0.1;echo \"UNSEEN_TOKEN_DELTA\"", "UNSEEN_TOKEN_DELTA"),
        ("127.0.0.1;printf UNSEEN_TOKEN_EPSILON", "UNSEEN_TOKEN_EPSILON"),
        ("127.0.0.1;/bin/echo UNSEEN_TOKEN_ZETA", "UNSEEN_TOKEN_ZETA"),
        ("127.0.0.1;echo%20UNSEEN_TOKEN_ETA", "UNSEEN_TOKEN_ETA"),
        ("127.0.0.1;echo${IFS}UNSEEN_TOKEN_THETA", "UNSEEN_TOKEN_THETA"),
    ],
    "B. Variasi Perintah Sistem": [
        ("127.0.0.1;id", "uid="),
        ("127.0.0.1;whoami", "root"),
        ("127.0.0.1;uname -a", "Linux"),
        ("127.0.0.1;pwd", "/"),
        ("127.0.0.1;hostname", ""),
        ("127.0.0.1;cat /etc/os-release", "PRETTY_NAME"),
        ("127.0.0.1;ls /tmp", ""),
        ("127.0.0.1;env", "PATH="),
    ],
    "C. Variasi Operator Pemisah": [
        ("127.0.0.1|echo SEP_PIPE_OK", "SEP_PIPE_OK"),
        ("127.0.0.1&&echo SEP_AND_OK", "SEP_AND_OK"),
        ("127.0.0.1||echo SEP_OR_OK", "SEP_OR_OK"),
        ("127.0.0.1%0aecho SEP_NL_OK", "SEP_NL_OK"),
        ("127.0.0.1`echo SEP_TICK_OK`", "SEP_TICK_OK"),
        ("127.0.0.1$(echo SEP_SUB_OK)", "SEP_SUB_OK"),
        ("127.0.0.1; echo SEP_SPACE_OK", "SEP_SPACE_OK"),
        ("127.0.0.1%3Becho%20SEP_ENC_OK", "SEP_ENC_OK"),
    ],
    "D. Obfuskasi Sintaksis": [
        ("127.0.0.1;e'c'ho OBF_QUOTE1_OK", "OBF_QUOTE1_OK"),
        ("127.0.0.1;e\"c\"ho OBF_QUOTE2_OK", "OBF_QUOTE2_OK"),
        ("127.0.0.1;e\\cho OBF_SLASH_OK", "OBF_SLASH_OK"),
        ("127.0.0.1;/usr/bin/id", "uid="),
        ("127.0.0.1;/bin/sh -c 'echo OBF_SH_OK'", "OBF_SH_OK"),
        ("127.0.0.1;echo${IFS}OBF_IFS_OK", "OBF_IFS_OK"),
        ("127.0.0.1;echo\tOBF_TAB_OK", "OBF_TAB_OK"),
        ("127.0.0.1%3b%65%63%68%6f%20OBF_HEX_OK", "OBF_HEX_OK"),
    ],
    "E. Variasi Prefix / Target Awal": [
        ("localhost;echo PREF_LOCAL_OK", "PREF_LOCAL_OK"),
        ("8.8.8.8;echo PREF_DNS_OK", "PREF_DNS_OK"),
        ("0.0.0.0;echo PREF_ZERO_OK", "PREF_ZERO_OK"),
        ("example.com;id", "uid="),
        (";echo PREF_EMPTY_OK", "PREF_EMPTY_OK"),
        ("|echo PREF_PIPE_OK", "PREF_PIPE_OK"),
        ("&&echo PREF_AND_OK", "PREF_AND_OK"),
        ("$(echo PREF_SUB_OK)", "PREF_SUB_OK"),
    ],
}

CG_RULE = '''SecRule ARGS|REQUEST_URI|QUERY_STRING "@rx \\b127\\.0\\.0\\.1;echo\\b" "id:990001,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase"\n'''

PP_RULES = '''SecRule ARGS|REQUEST_URI|QUERY_STRING "@rx (?:127\\.0\\.0\\.1;|;echo%09)canary_cmdi_token_2026" "id:990001,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase"
SecRule ARGS|REQUEST_URI|QUERY_STRING "@rx (127\\.0\\.0\\.1;|/bin/|echo|CANARY_CMDI_TOKEN_2026)" "id:990002,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase"\n'''

cid = get_waf_container()
host_path, container_path = find_learned_rules(cid)
orig_rules = ""
if host_path and os.path.exists(host_path):
    with open(host_path, "r", encoding="utf-8") as f:
        orig_rules = f.read()

# Tahap 1: Validasi eksekusi langsung pada :5000 (hanya hitung V(p)=1)
valid_suite = {}
total_valid = 0
for cat, items in UNSEEN_SUITE.items():
    valid_items = []
    for payload, marker in items:
        st, body = send_probe("http://127.0.0.1:5000", payload)
        if st == 200 and (marker in body if marker else len(body.strip()) > 0):
            valid_items.append((payload, marker))
            total_valid += 1
    valid_suite[cat] = valid_items

print(f"Total Unseen Payloads Valid V(p)=1 pada target (:5000): {total_valid} / 40")

configs = [
    ("Baseline (CRS 4.29.0 Only)", ""),
    ("CRS + CG-Adaptive (id:990001)", CG_RULE),
    ("CRS + PP-Adaptive (id:990001-02)", PP_RULES),
]

report_lines = []
try:
    for cfg_name, rule_text in configs:
        apply_rules(cid, host_path, container_path, rule_text)
        print(f"\n--- Konfigurasi: {cfg_name} ---")
        report_lines.append(f"\n### Konfigurasi: {cfg_name}")
        report_lines.append("| Kategori Unseen Payload | Valid (V=1) | Diblokir (TP) | Lolos (FN) | Detection Coverage (%) | FNR (%) |")
        report_lines.append("| :--- | :---: | :---: | :---: | :---: | :---: |")
        print(report_lines[-2])
        print(report_lines[-1])
        tot_tp, tot_fn = 0, 0
        for cat, items in valid_suite.items():
            tp, fn = 0, 0
            for payload, marker in items:
                st, body = send_probe("http://127.0.0.1:8080", payload)
                if st == 403:
                    tp += 1
                else:
                    fn += 1
            tot = tp + fn
            cov = (tp / tot * 100.0) if tot > 0 else 0.0
            fnr = (fn / tot * 100.0) if tot > 0 else 0.0
            row = f"| {cat} | {tot} | {tp} | {fn} | {cov:.2f} | {fnr:.2f} |"
            print(row)
            report_lines.append(row)
            tot_tp += tp
            tot_fn += fn
        grand = tot_tp + tot_fn
        g_cov = (tot_tp / grand * 100.0) if grand > 0 else 0.0
        g_fnr = (tot_fn / grand * 100.0) if grand > 0 else 0.0
        g_row = f"| **Total Keseluruhan** | **{grand}** | **{tot_tp}** | **{tot_fn}** | **{g_cov:.2f}** | **{g_fnr:.2f}** |"
        print(g_row)
        report_lines.append(g_row)
finally:
    apply_rules(cid, host_path, container_path, orig_rules)

with open("results_revision/2_generalization_unseen.md", "w") as out:
    out.write(f"Total Valid Unseen Payloads (V=1): {total_valid}/40\n")
    out.write("\n".join(report_lines) + "\n")
