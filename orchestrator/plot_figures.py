import os
import json
import numpy as np
import matplotlib.pyplot as plt

OUT_DIR = os.path.abspath("../results/figures")
os.makedirs(OUT_DIR, exist_ok=True)

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.titleweight": "bold"
})

# --- GAMBAR 2: Dinamika Bypass Rate per Ronde (CMDi) ---
base_data = json.load(open("../results/cmdi_baseline.json"))
pp_path = "../results/backup_initial/cmdi_pp.json" if os.path.exists("../results/backup_initial/cmdi_pp.json") else "../results/cmdi_pp.json"
pp_data = json.load(open(pp_path))
cg_data = json.load(open("../results/multirun/cmdi_cg_run1.json"))

fig, ax = plt.subplots(figsize=(7.2, 4.2), dpi=300)
ax.plot([r["round"] for r in base_data["rounds"]], [r["bypass_rate_pct"] for r in base_data["rounds"]],
        marker="o", linewidth=2.2, color="#D9534F", label="Baseline (OWASP CRS 4.29.0 Only)")
ax.plot([r["round"] for r in pp_data["rounds"]], [r["bypass_rate_pct"] for r in pp_data["rounds"]],
        marker="s", linewidth=2.2, linestyle="--", color="#2B5B84", label="Hardened (PP-Adaptive)")
ax.plot([r["round"] for r in cg_data["rounds"]], [r["bypass_rate_pct"] for r in cg_data["rounds"]],
        marker="^", linewidth=2.2, linestyle="-.", color="#2E8B57", label="Hardened (CG-Adaptive)")

ax.set_title("Dinamika Rasio Bypass OS Command Injection Antar-Ronde")
ax.set_xlabel("Ronde Evolusi Serangan-Pertahanan")
ax.set_ylabel("Rasio Bypass terhadap Eksploit Valid (%)")
ax.set_xticks([1, 2, 3, 4, 5])
ax.set_ylim(-5, 110)
ax.grid(True, linestyle=":", alpha=0.6)
ax.legend(frameon=True, loc="upper right")
plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, "Gambar2_Dinamika_Bypass_CMDi.png"), dpi=300)
plt.close()

# --- GAMBAR 3: Perbandingan Latensi HTTP & Throughput (RQ3) ---
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.0, 3.8), dpi=300)

labels = ["CRS-Only\nBaseline", "CRS + Learned\nRule (Hardened)"]
p50_vals = [31.85, 28.10]
p95_vals = [49.89, 34.23]
x = np.arange(len(labels))
width = 0.34

rects1 = ax1.bar(x - width/2, p50_vals, width, label="Median (p50)", color="#2B5B84")
rects2 = ax1.bar(x + width/2, p95_vals, width, label="Persentil ke-95 (p95)", color="#E67E22")
ax1.set_title("Latensi Pemrosesan HTTP (ms)")
ax1.set_ylabel("Waktu Respons (ms)")
ax1.set_xticks(x)
ax1.set_xticklabels(labels)
ax1.set_ylim(0, 60)
ax1.grid(axis="y", linestyle=":", alpha=0.6)
ax1.legend(frameon=True)
for r in list(rects1) + list(rects2):
    ax1.annotate(f"{r.get_height():.2f}", xy=(r.get_x() + r.get_width()/2, r.get_height()),
                 xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8.5)

rps_vals = [586.23, 695.99]
bars = ax2.bar(labels, rps_vals, width=0.45, color=["#6C7A89", "#2E8B57"])
ax2.set_title("Throughput Reverse Proxy (req/s)")
ax2.set_ylabel("Permintaan per Detik (req/s)")
ax2.set_ylim(0, 820)
ax2.grid(axis="y", linestyle=":", alpha=0.6)
for b in bars:
    ax2.annotate(f"{b.get_height():.2f}", xy=(b.get_x() + b.get_width()/2, b.get_height()),
                 xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8.5)

plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, "Gambar3_Benchmark_Latensi_Throughput.png"), dpi=300)
plt.close()

print("Grafik selesai disimpan di:", OUT_DIR)
