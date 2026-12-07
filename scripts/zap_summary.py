"""Resume el reporte JSON de OWASP ZAP: cuenta alertas por riesgo y genera una tabla Markdown.

Uso: python3 zap_summary.py reports/zap_report.json reports/zap_summary.md
Genera ademas reports/zap_high_count.txt (usado por Jenkins para marcar UNSTABLE).
"""
import json
import os
import sys

RISK = {"3": "ALTO", "2": "MEDIO", "1": "BAJO", "0": "INFORMATIVO"}


def main(src, dst):
    out_dir = os.path.dirname(dst) or "."
    try:
        with open(src, encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, json.JSONDecodeError):
        print(f"No se encontro reporte ZAP valido en {src}")
        open(os.path.join(out_dir, "zap_high_count.txt"), "w").write("0")
        return

    alerts = [a for site in report.get("site", []) for a in site.get("alerts", [])]
    alerts.sort(key=lambda a: -int(a.get("riskcode", 0)))
    counts = {v: 0 for v in RISK.values()}
    lines = ["| Riesgo | Alerta | CWE | Instancias | Ejemplo URL |", "|---|---|---|---|---|"]
    for a in alerts:
        risk = RISK.get(str(a.get("riskcode")), "?")
        counts[risk] = counts.get(risk, 0) + 1
        inst = a.get("instances", [])
        url = inst[0].get("uri", "") if inst else ""
        lines.append(f"| {risk} | {a.get('name')} | {a.get('cweid')} | {len(inst)} | {url} |")

    resumen = " | ".join(f"{k}: {v}" for k, v in counts.items())
    md = f"# Resumen OWASP ZAP\n\n**{resumen}**\n\n" + "\n".join(lines) + "\n"
    with open(dst, "w", encoding="utf-8") as fh:
        fh.write(md)
    with open(os.path.join(out_dir, "zap_high_count.txt"), "w") as fh:
        fh.write(str(counts["ALTO"]))
    print(md)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
