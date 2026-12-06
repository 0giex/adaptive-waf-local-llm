import os
import sys
import json
import shutil
import statistics
import subprocess

NUM_RUNS = 3
MODES = ["pp", "cg"]
OUT_DIR = os.path.abspath("../results/multirun")
os.makedirs(OUT_DIR, exist_ok=True)

summary_report = {}

for mode in MODES:
    print(f"\n==========================================")
    print(f"MEMULAI {NUM_RUNS} INDEPENDENT RUNS: cmdi_{mode}")
    print(f"==========================================")
    run_records = []

    for run_idx in range(1, NUM_RUNS + 1):
        print(f"\n--- [cmdi_{mode}] Run {run_idx}/{NUM_RUNS} ---")
        subprocess.run([sys.executable, "run_experiment.py", "cmdi", mode], check=True)

        src_json = f"../results/cmdi_{mode}.json"
        dst_json = os.path.join(OUT_DIR, f"cmdi_{mode}_run{run_idx}.json")
        shutil.copy(src_json, dst_json)

        with open(dst_json, "r", encoding="utf-8") as f:
            data = json.load(f)

        conv_round = len(data["rounds"])
        rec = {
            "run": run_idx,
            "unique_bypasses": data["total_unique_bypasses"],
            "convergence_round": conv_round,
            "accepted_rules": data["total_accepted_rules"],
            "syntax_validity_pct": data["syntax_validity_pct"],
            "added_fpr_pct": data["final_added_fpr_pct"],
            "rules": data["accepted_rules"]
        }
        run_records.append(rec)

    def _stats(key: str):
        vals = [r[key] for r in run_records]
        avg = statistics.mean(vals)
        sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
        med = statistics.median(vals)
        return {
            "values": vals,
            "mean_sd": f"{avg:.2f} ± {sd:.2f}",
            "median_range": f"{med:.1f} [{min(vals)}-{max(vals)}]"
        }

    summary_report[f"cmdi_{mode}"] = {
        "per_run": run_records,
        "aggregated": {
            "unique_bypasses": _stats("unique_bypasses"),
            "convergence_round": _stats("convergence_round"),
            "accepted_rules": _stats("accepted_rules"),
            "syntax_validity_pct": _stats("syntax_validity_pct"),
            "added_fpr_pct": _stats("added_fpr_pct")
        }
    }

report_path = os.path.join(OUT_DIR, "multirun_summary.json")
with open(report_path, "w", encoding="utf-8") as f:
    json.dump(summary_report, f, indent=2)

print("\n==========================================")
print("RINGKASAN STATISTIK LINTAS 3 PERCOBAAN")
print("==========================================")
for key, val in summary_report.items():
    agg = val["aggregated"]
    print(f"\nSkenario: {key.upper()}")
    print("  Unique Bypasses   | Mean±SD:", agg["unique_bypasses"]["mean_sd"], "| Median [Min-Max]:", agg["unique_bypasses"]["median_range"])
    print("  Ronde Konvergensi | Mean±SD:", agg["convergence_round"]["mean_sd"], "| Median [Min-Max]:", agg["convergence_round"]["median_range"])
    print("  Aturan Diterima   | Mean±SD:", agg["accepted_rules"]["mean_sd"], "| Median [Min-Max]:", agg["accepted_rules"]["median_range"])
    print("  Validitas Sintaks | Mean±SD:", agg["syntax_validity_pct"]["mean_sd"], "%")
    print("  Added FPR         | Mean±SD:", agg["added_fpr_pct"]["mean_sd"], "%")
print(f"\nLaporan lengkap tersimpan di: {report_path}")
