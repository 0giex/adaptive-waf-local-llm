import os, json, glob

def levenshtein(s1, s2):
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row
    return prev_row[-1]

def norm_levenshtein(a, b):
    denom = max(len(a), len(b))
    return 0.0 if denom == 0 else levenshtein(a, b) / denom

def run_dbscan(payloads, eps, min_samples):
    n = len(payloads)
    dist_matrix = [[norm_levenshtein(payloads[i], payloads[j]) for j in range(n)] for i in range(n)]
    visited = [False] * n
    labels = [-1] * n
    cluster_id = 0

    def region_query(idx):
        return [j for j in range(n) if dist_matrix[idx][j] <= eps]

    for i in range(n):
        if visited[i]:
            continue
        visited[i] = True
        neighbors = region_query(i)
        if len(neighbors) < min_samples:
            labels[i] = -1
        else:
            labels[i] = cluster_id
            seeds = list(neighbors)
            k = 0
            while k < len(seeds):
                curr = seeds[k]
                if not visited[curr]:
                    visited[curr] = True
                    curr_neighbors = region_query(curr)
                    if len(curr_neighbors) >= min_samples:
                        for nb in curr_neighbors:
                            if nb not in seeds:
                                seeds.append(nb)
                if labels[curr] == -1:
                    labels[curr] = cluster_id
                k += 1
            cluster_id += 1
    return labels

def extract_bypasses(obj, found):
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = k.lower()
            if any(tag in kl for tag in ["bypass", "evasion"]) and isinstance(v, list):
                for item in v:
                    if isinstance(item, str) and len(item) > 3:
                        found.add(item)
                    elif isinstance(item, dict) and "payload" in item:
                        found.add(str(item["payload"]))
            elif obj.get("bypass") is True or obj.get("bypassed") is True:
                if "payload" in obj and isinstance(obj["payload"], str):
                    found.add(obj["payload"])
            extract_bypasses(v, found)
    elif isinstance(obj, list):
        for item in obj:
            extract_bypasses(item, found)

payload_set = set()
for root, _, files in os.walk("."):
    if any(skip in root for skip in ["venv", ".git", "results_revision", "scripts_revision"]):
        continue
    for f in files:
        if f.endswith(".json") and "lfi" not in f.lower():
            try:
                with open(os.path.join(root, f), "r", encoding="utf-8") as fp:
                    data = json.load(fp)
                    extract_bypasses(data, payload_set)
            except Exception:
                pass

payloads = sorted(payload_set)
print(f"Total payload bypass unik CMDi yang diekstrak dari log JSON: {len(payloads)}")
for idx, p in enumerate(payloads[:10], 1):
    print(f"  [{idx}] {p}")
if len(payloads) > 10:
    print(f"  ... (+{len(payloads)-10} payload lainnya)")

print("\n=== TABEL ANALISIS SENSITIVITAS DBSCAN ===")
print("| Epsilon (eps) | min_samples | Jumlah Klaster | Jumlah Noise | Ukuran Klaster Terbesar | Klaster Singleton |")
print("| :---: | :---: | :---: | :---: | :---: | :---: |")

rows = []
for eps in [0.1, 0.2, 0.3, 0.4, 0.5]:
    for ms in [1, 2, 3]:
        labels = run_dbscan(payloads, eps, ms)
        clusters = {}
        noise = 0
        for lbl in labels:
            if lbl == -1:
                noise += 1
            else:
                clusters[lbl] = clusters.get(lbl, 0) + 1
        n_clusters = len(clusters)
        max_sz = max(clusters.values()) if clusters else 0
        singletons = sum(1 for sz in clusters.values() if sz == 1)
        line = f"| {eps:.1f} | {ms} | {n_clusters} | {noise} | {max_sz} | {singletons} |"
        print(line)
        rows.append(line)

with open("results_revision/1_dbscan_sensitivity.md", "w") as out:
    out.write(f"Total unique CMDi bypass payloads: {len(payloads)}\n\n")
    out.write("| Epsilon (eps) | min_samples | Jumlah Klaster | Jumlah Noise | Ukuran Klaster Terbesar | Klaster Singleton |\n")
    out.write("| :---: | :---: | :---: | :---: | :---: | :---: |\n")
    out.write("\n".join(rows) + "\n")
