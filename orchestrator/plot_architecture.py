import os
import matplotlib.pyplot as plt
import matplotlib.patches as patches

OUT_DIR = os.path.abspath("../results/figures")
os.makedirs(OUT_DIR, exist_ok=True)

fig, ax = plt.subplots(figsize=(10.5, 6.4), dpi=300)
ax.set_xlim(0, 10.4)
ax.set_ylim(0, 6.4)
ax.axis("off")

def draw_box(x, y, w, h, title, subtitle, facecolor="#F8FAFC", edgecolor="#334155"):
    box = patches.FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.04,rounding_size=0.12",
        facecolor=facecolor, edgecolor=edgecolor, linewidth=1.6
    )
    ax.add_patch(box)
    ax.text(x + w/2, y + h*0.64, title, ha="center", va="center",
            fontsize=9.5, fontweight="bold", color="#0F172A")
    ax.text(x + w/2, y + h*0.30, subtitle, ha="center", va="center",
            fontsize=8.2, color="#475569")

# Judul Diagram
ax.text(5.2, 6.22, "Arsitektur Penguatan WAF Adaptif Berbasis Siklus Tertutup Local LLM",
        ha="center", va="center", fontsize=11.5, fontweight="bold", color="#0F172A")

# Baris Atas: Serangan & Execution Oracle
draw_box(0.4, 4.25, 2.6, 1.15, "1. Attack Agent", "Local LLM: qwen2.5-coder:7b\n(Mutasi Payload Obfuskasi)", "#EFF6FF", "#2563EB")
draw_box(3.8, 4.25, 2.6, 1.15, "2. Execution Oracle (Stage 1)", "Direct Target App (:5000)\nVerifikasi Eksekusi Canary", "#F8FAFC", "#475569")
draw_box(7.2, 4.25, 2.6, 1.15, "3. ModSecurity WAF (Stage 2)", "Reverse Proxy (:8080)\nOWASP CRS 4.29.0 + Learned Rules", "#FEF2F2", "#DC2626")

# Baris Tengah: Clustering, Sintesis & Admission Gate
draw_box(7.2, 2.15, 2.6, 1.15, "4. Payload Clustering", "Algoritma DBSCAN\n(Normalized Levenshtein eps=0.3)", "#F8FAFC", "#475569")
draw_box(3.8, 2.15, 2.6, 1.15, "5. Defense Agent", "Local LLM: qwen2.5-coder:7b\nSintesis Direktif SecRule @rx", "#EFF6FF", "#2563EB")
draw_box(0.4, 2.15, 2.6, 1.15, "6. Admission Gate", "1. apachectl -t  |  2. Coverage > 0\n3. FPR <= 0.5% (500 Benign)", "#FFFBEB", "#D97706")

# Baris Bawah: Penyimpanan Aturan Dinamis
draw_box(3.8, 0.35, 2.6, 1.05, "7. Dynamic Ruleset", "waf/learned_rules.conf\n(Apache Graceful Reload)", "#ECFDF5", "#059669")

arrow_kw = dict(arrowstyle="-|>,head_length=0.5,head_width=0.3", lw=1.4, color="#334155")

# Panah Alur Utama
ax.annotate("", xy=(3.76, 4.82), xytext=(3.04, 4.82), arrowprops=arrow_kw)
ax.text(3.40, 4.96, "Kandidat", ha="center", fontsize=8, color="#334155")

ax.annotate("", xy=(7.16, 4.82), xytext=(6.44, 4.82), arrowprops=arrow_kw)
ax.text(6.80, 4.96, "Valid (V=1)", ha="center", fontsize=8, color="#334155")

ax.annotate("", xy=(8.50, 3.34), xytext=(8.50, 4.21), arrowprops=arrow_kw)
ax.text(8.62, 3.78, "Bypass\n(200 OK)", ha="left", va="center", fontsize=8, color="#DC2626", fontweight="bold")

ax.annotate("", xy=(6.44, 2.72), xytext=(7.16, 2.72), arrowprops=arrow_kw)
ax.text(6.80, 2.86, "Klaster", ha="center", fontsize=8, color="#334155")

ax.annotate("", xy=(3.04, 2.62), xytext=(3.76, 2.62), arrowprops=arrow_kw)
ax.text(3.40, 2.42, "SecRule", ha="center", fontsize=8, color="#334155")

# Panah Retry (Admission Gate -> Defense Agent)
ax.annotate("", xy=(3.76, 2.95), xytext=(3.04, 2.95),
            arrowprops=dict(arrowstyle="-|>,head_length=0.45,head_width=0.25", lw=1.2, ls="--", color="#D97706"))
ax.text(3.40, 3.08, "Ditolak", ha="center", fontsize=7.8, color="#B45309")

# Panah Admission Gate -> Dynamic Ruleset
ax.plot([1.70, 1.70, 3.76], [2.11, 0.87, 0.87], color="#059669", lw=1.5)
ax.annotate("", xy=(3.76, 0.87), xytext=(3.60, 0.87),
            arrowprops=dict(arrowstyle="-|>,head_length=0.5,head_width=0.3", lw=1.5, color="#059669"))
ax.text(2.70, 1.00, "Lolos Uji (Accepted)", ha="center", fontsize=8, color="#059669", fontweight="bold")

# Panah Dynamic Ruleset -> ModSecurity WAF (Hot Reload)
ax.plot([6.44, 10.10, 10.10, 9.84], [0.87, 0.87, 4.82, 4.82], color="#059669", lw=1.4, ls="--")
ax.annotate("", xy=(9.84, 4.82), xytext=(9.98, 4.82),
            arrowprops=dict(arrowstyle="-|>,head_length=0.5,head_width=0.3", lw=1.4, color="#059669"))
ax.text(8.25, 1.00, "Perbarui Aturan WAF Secara Dinamis", ha="center", fontsize=8, color="#059669")

# Panah Umpan Balik (ModSecurity WAF -> Attack Agent)
ax.plot([8.50, 8.50, 1.70, 1.70], [5.44, 5.82, 5.82, 5.44], color="#2563EB", lw=1.3, ls=":")
ax.annotate("", xy=(1.70, 5.44), xytext=(1.70, 5.58),
            arrowprops=dict(arrowstyle="-|>,head_length=0.5,head_width=0.3", lw=1.3, color="#2563EB"))
ax.text(5.10, 5.91, "Umpan Balik Ronde Berikutnya: Blocked Seeds (403) & Residual Bypasses",
        ha="center", fontsize=8, color="#1D4ED8")

plt.tight_layout()
out_path = os.path.join(OUT_DIR, "Gambar1_Arsitektur_Sistem.png")
plt.savefig(out_path, dpi=300)
plt.close()
print("Diagram arsitektur tersimpan di:", out_path)
