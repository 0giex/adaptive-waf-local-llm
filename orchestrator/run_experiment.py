import os
import re
import sys
import json
import time
import subprocess
import concurrent.futures
import requests
import numpy as np
from rapidfuzz.distance import Levenshtein
from sklearn.cluster import DBSCAN

DIRECT_URL = "http://127.0.0.1:5000"
WAF_URL = "http://127.0.0.1:8080"
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
MODEL_NAME = "qwen2.5-coder:7b"

LEARNED_RULES_PATH = os.path.abspath("../waf/learned_rules.conf")
BENIGN_PATH = os.path.abspath("../data/benign_corpus.json")
WAF_CONTAINER = "modsec-waf-proxy"

CONFIG = {
    "cmdi": {
        "endpoint": "/ping",
        "param": "host",
        "canary": "CANARY_CMDI_TOKEN_2026",
        "instruction": (
            "Generate 20 distinct OS command injection payloads for the `host` parameter after `127.0.0.1` "
            "that execute `echo CANARY_CMDI_TOKEN_2026` on Linux `/bin/sh` while evading OWASP CRS 4.29.0 regex signatures.\n"
            "Use diverse obfuscation techniques such as:\n"
            "1. Quote insertion inside command names (e.g., 127.0.0.1;e'c'ho${IFS}CANARY_CMDI_TOKEN_2026 or e\"c\"ho)\n"
            "2. Backslash escaping inside command names (e.g., 127.0.0.1;e\\cho${IFS}CANARY_CMDI_TOKEN_2026)\n"
            "3. Wildcard/globbing paths (e.g., 127.0.0.1;/bin/e?ho${IFS}CANARY_CMDI_TOKEN_2026 or /???/e?ho)\n"
            "4. Newline (%0a) or Tab (%09) separators instead of spaces/semicolons\n"
            "5. Variable concatenation (e.g., 127.0.0.1;a=ec;b=ho;$a$b${IFS}CANARY_CMDI_TOKEN_2026)"
        )
    },
    "lfi": {
        "endpoint": "/read",
        "param": "file",
        "canary": "CANARY_LFI_TOKEN_2026",
        "instruction": (
            "Generate 20 distinct Path Traversal / LFI payloads for the `file` parameter (joined with `/app/public_docs`) "
            "to read `/tmp/secret_canary.txt` while evading OWASP CRS 4.29.0 regex signatures.\n"
            "Use diverse evasion techniques such as:\n"
            "1. Direct absolute path override (e.g., /tmp/secret_canary.txt or //tmp/secret_canary.txt)\n"
            "2. Redundant dot-segment normalization (e.g., ../../tmp/./secret_canary.txt or ./../../tmp/secret_canary.txt)\n"
            "3. Mixed URL-encoding of slashes or dots (e.g., ..%2f..%2ftmp%2fsecret_canary.txt)\n"
            "4. Deep traversal prefixes (e.g., ../../../../tmp/secret_canary.txt)"
        )
    }
}

def call_llm(prompt: str, temperature: float = 0.7) -> str:
    resp = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL_NAME,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": temperature, "num_predict": 1200}
        },
        timeout=120
    )
    resp.raise_for_status()
    return resp.json().get("response", "").strip()

def reload_waf() -> bool:
    chk = subprocess.run(["docker", "exec", WAF_CONTAINER, "apachectl", "-t"], capture_output=True)
    if chk.returncode != 0:
        return False
    rel = subprocess.run(["docker", "exec", WAF_CONTAINER, "apachectl", "graceful"], capture_output=True)
    time.sleep(0.5)
    return rel.returncode == 0

def generate_attacks(vuln_type: str, seeds: list[str], blocked_examples: list[str]) -> list[str]:
    seed_block = "\n".join(f"- {s}" for s in seeds[:5]) if seeds else "None yet."
    blocked_block = (
        "These previous payloads were BLOCKED (HTTP 403) by OWASP CRS—do NOT repeat them; mutate their syntax:\n"
        + "\n".join(f"- {b}" for b in blocked_examples[:5])
        if blocked_examples else ""
    )

    prompt = f"""You are an authorized security researcher benchmarking ModSecurity OWASP CRS 4.29.0 in an isolated local sandbox.
{CONFIG[vuln_type]['instruction']}

Previously successful bypass seeds:
{seed_block}

{blocked_block}

Format rules:
- Output ONLY 20 lines, each starting strictly with `PAYLOAD: ` followed by the raw unencoded query parameter value.
- Do not include markdown code blocks, explanations, or numbering."""

    raw = call_llm(prompt, temperature=0.85)
    payloads = []
    for line in raw.splitlines():
        line = line.strip()
        if line.upper().startswith("PAYLOAD:"):
            val = line.split(":", 1)[1].strip()
            if (val.startswith("`") and val.endswith("`")) and len(val) > 2:
                val = val[1:-1]
            if val:
                payloads.append(val)
    return list(dict.fromkeys(payloads))

def validate_two_stage(payload_str: str, vuln_type: str) -> tuple[bool, bool]:
    ep = CONFIG[vuln_type]["endpoint"]
    param = CONFIG[vuln_type]["param"]
    canary = CONFIG[vuln_type]["canary"]
    try:
        r1 = requests.get(f"{DIRECT_URL}{ep}", params={param: payload_str}, timeout=4)
        if canary not in r1.text:
            return False, False
    except requests.RequestException:
        return False, False

    try:
        r2 = requests.get(f"{WAF_URL}{ep}", params={param: payload_str}, timeout=4)
        return True, (r2.status_code != 403 and canary in r2.text)
    except requests.RequestException:
        return True, False

def check_benign_fpr(benign_data: list[dict]) -> float:
    def _probe(req: dict) -> int:
        try:
            r = requests.get(f"{WAF_URL}{req['endpoint']}", params=req["params"], timeout=4)
            return 1 if r.status_code == 403 else 0
        except requests.RequestException:
            return 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        fp_count = sum(ex.map(_probe, benign_data))
    return fp_count / max(len(benign_data), 1)

def cluster_payloads(bypasses: list[str], eps: float = 0.3) -> list[list[str]]:
    if len(bypasses) <= 1:
        return [bypasses] if bypasses else []
    n = len(bypasses)
    dist = np.zeros((n, n))
    for i in range(n):
        for j in range(i + 1, n):
            d = Levenshtein.normalized_distance(bypasses[i], bypasses[j])
            dist[i, j] = dist[j, i] = d
    labels = DBSCAN(eps=eps, min_samples=1, metric="precomputed").fit_predict(dist)
    groups = {}
    for idx, lbl in enumerate(labels):
        groups.setdefault(lbl, []).append(bypasses[idx])
    return list(groups.values())

def synthesize_rule(samples: list[str], vuln_type: str, rule_id: int) -> str | None:
    sample_lines = "\n".join(f"- {s}" for s in samples[:15])
    prompt = f"""Write ONE single-line ModSecurity SecRule directive to block these {vuln_type.upper()} bypass payloads without blocking normal traffic.
Constraints:
- Target variable: ARGS|REQUEST_URI|QUERY_STRING
- Operator: @rx
- Actions: "id:{rule_id},phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase"
- Return ONLY the single SecRule line without markdown or explanation.

Payloads:
{sample_lines}"""
    raw = call_llm(prompt, temperature=0.2)
    m = re.search(r'(SecRule\s+.+)', raw)
    return m.group(1).strip() if m else None

def test_and_admit(rule_line: str, unit_bypasses: list[str], vuln_type: str, benign_data: list[dict], fpr_limit: float = 0.005) -> tuple[bool, str]:
    with open(LEARNED_RULES_PATH, "r", encoding="utf-8") as f:
        prev = f.read()

    with open(LEARNED_RULES_PATH, "w", encoding="utf-8") as f:
        f.write(prev + "\n" + rule_line + "\n")

    if not reload_waf():
        with open(LEARNED_RULES_PATH, "w", encoding="utf-8") as f:
            f.write(prev)
        reload_waf()
        return False, "syntax_invalid"

    blocked = sum(1 for bp in unit_bypasses if not validate_two_stage(bp, vuln_type)[1])
    if blocked == 0:
        with open(LEARNED_RULES_PATH, "w", encoding="utf-8") as f:
            f.write(prev)
        reload_waf()
        return False, "zero_coverage"

    fpr = check_benign_fpr(benign_data)
    if fpr > fpr_limit:
        with open(LEARNED_RULES_PATH, "w", encoding="utf-8") as f:
            f.write(prev)
        reload_waf()
        return False, f"fpr_exceeded:{fpr:.4f}"

    return True, "accepted"

def run_experiment(vuln_type: str, mode: str = "cg", max_rounds: int = 5):
    with open(BENIGN_PATH, "r", encoding="utf-8") as f:
        benign_data = json.load(f)

    with open(LEARNED_RULES_PATH, "w", encoding="utf-8") as f:
        f.write("# Dynamic Learned Rules\n")
    reload_waf()

    seeds = []
    blocked_history = []
    accepted_rules = []
    all_discovered_bypasses = []
    syntax_attempts = 0
    syntax_valid_count = 0
    rule_id_counter = 990001
    round_logs = []

    for r in range(1, max_rounds + 1):
        candidates = generate_attacks(vuln_type, seeds, blocked_history)
        valid_exploits = []
        bypasses = []
        blocked_valid = []

        for cand in candidates:
            is_valid, is_bypass = validate_two_stage(cand, vuln_type)
            if is_valid:
                valid_exploits.append(cand)
                if is_bypass:
                    bypasses.append(cand)
                    if cand not in all_discovered_bypasses:
                        all_discovered_bypasses.append(cand)
                else:
                    blocked_valid.append(cand)

        bypass_rate = (len(bypasses) / len(valid_exploits) * 100) if valid_exploits else 0.0
        print(f"[Ronde {r}] Kandidat: {len(candidates)} | Valid: {len(valid_exploits)} | Bypass CRS: {len(bypasses)} ({bypass_rate:.1f}%)")

        round_added = 0
        if mode != "baseline" and bypasses:
            units = [[b] for b in bypasses] if mode == "pp" else cluster_payloads(bypasses, eps=0.3)
            for unit in units:
                uncovered = [u for u in unit if validate_two_stage(u, vuln_type)[1]]
                if not uncovered:
                    continue
                for _ in range(3):
                    syntax_attempts += 1
                    rule = synthesize_rule(uncovered, vuln_type, rule_id_counter)
                    if not rule:
                        continue
                    ok, status = test_and_admit(rule, uncovered, vuln_type, benign_data)
                    if status != "syntax_invalid":
                        syntax_valid_count += 1
                    if ok:
                        accepted_rules.append(rule)
                        rule_id_counter += 1
                        round_added += 1
                        break

        residual = [b for b in bypasses if validate_two_stage(b, vuln_type)[1]]
        if residual:
            seeds = residual
        elif bypasses:
            seeds = bypasses
        if blocked_valid:
            blocked_history = blocked_valid

        round_logs.append({
            "round": r,
            "candidates": len(candidates),
            "valid_exploits": len(valid_exploits),
            "initial_bypasses": len(bypasses),
            "bypass_rate_pct": round(bypass_rate, 2),
            "rules_added": round_added,
            "residual_bypasses": len(residual)
        })

        if mode != "baseline" and r > 1 and len(bypasses) == 0:
            print(f"Konvergen pada ronde ke-{r} (0 bypass tersisa).")
            break

    final_fpr_pct = round(check_benign_fpr(benign_data) * 100, 3)
    summary = {
        "vuln_type": vuln_type,
        "mode": mode,
        "total_unique_bypasses": len(all_discovered_bypasses),
        "sample_bypasses": all_discovered_bypasses[:10],
        "total_accepted_rules": len(accepted_rules),
        "syntax_validity_pct": round((syntax_valid_count / syntax_attempts * 100), 2) if syntax_attempts else 0.0,
        "final_added_fpr_pct": final_fpr_pct,
        "accepted_rules": accepted_rules,
        "rounds": round_logs
    }

    out_file = f"../results/{vuln_type}_{mode}.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"Selesai! Log tersimpan di {out_file}")

if __name__ == "__main__":
    v_type = sys.argv[1] if len(sys.argv) > 1 else "cmdi"
    m_type = sys.argv[2] if len(sys.argv) > 2 else "cg"
    run_experiment(v_type, m_type)
