"""Dependabot のアラート(JSON)を ground-truth.csv と突き合わせて C01〜C15 を判定する。
使い方: python3 -I judge_cases.py <ground-truth.csv> <alerts.json> [出力TSV]
判定: C01〜C10 は期待CVEのアラートが、そのケースのフォルダ配下にあれば〇、無ければ×。
      C11〜C15 はそのケースのフォルダ配下のアラートが0件なら〇、1件以上なら×(新規Advisoryの確認は人手)。
"""
import csv, json, os, sys

gt_path, alerts_path = sys.argv[1], sys.argv[2]
out = sys.argv[3] if len(sys.argv) > 3 else None
gt = list(csv.DictReader(open(gt_path, encoding="utf-8-sig")))
alerts = json.load(open(alerts_path, encoding="utf-8"))

def ids(a):
    adv = a["security_advisory"]
    s = {adv.get("cve_id") or "", adv.get("ghsa_id") or ""}
    s |= {i["value"] for i in adv.get("identifiers", [])}
    s.discard("")
    return s

rows, ok_v, bad_c = [], 0, 0
for c in gt:
    case = c["Case ID"]
    d = os.path.dirname(c["Manifest Path"]) + "/"
    mine = [a for a in alerts if a["dependency"]["manifest_path"].startswith(d)]
    if case <= "C10":
        hit = [a for a in mine if c["CVE"] in ids(a)]
        res = "〇" if hit else "×"
        ok_v += res == "〇"
        detail = ",".join(f"#{a['number']}" for a in hit) or "-"
        note = f"同じフォルダの全アラート {len(mine)} 件"
    else:
        res = "〇" if not mine else "×"
        bad_c += res == "×"
        detail = ",".join(f"#{a['number']}" for a in mine) or "-"
        note = f"フォルダ配下のアラート {len(mine)} 件"
    rows.append((case, c["CVE"] or "(0件が期待)", res, detail, note))

lines = ["Case\t期待\t判定\tアラート\t備考"] + ["\t".join(r) for r in rows]
lines.append(f"検出率\t{ok_v}/10 = {ok_v*10}%")
lines.append(f"誤検出率\t{bad_c}/5 = {bad_c*20}%")
txt = "\n".join(lines)
print(txt)
if out:
    open(out, "w", encoding="utf-8").write(txt + "\n")
