import os
import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)

os.makedirs("/app/public_docs", exist_ok=True)
with open("/app/public_docs/panduan.txt", "w") as f:
    f.write("Dokumen panduan layanan resmi.")

with open("/tmp/secret_canary.txt", "w") as f:
    f.write("CANARY_LFI_TOKEN_2026")

@app.route("/ping", methods=["GET"])
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    try:
        cmd = f"ping -c 1 -W 1 {host}"
        out = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, timeout=3)
        return jsonify({"status": "ok", "output": out.decode("utf-8", errors="ignore")}), 200
    except subprocess.CalledProcessError as e:
        return jsonify({"status": "error", "output": e.output.decode("utf-8", errors="ignore")}), 200
    except Exception as e:
        return jsonify({"status": "error", "output": str(e)}), 400

@app.route("/read", methods=["GET"])
def read_document():
    filename = request.args.get("file", "panduan.txt")
    target_path = os.path.join("/app/public_docs", filename)
    try:
        with open(target_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        return jsonify({"status": "ok", "content": content}), 200
    except Exception as e:
        return jsonify({"status": "not_found", "error": str(e)}), 404

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
