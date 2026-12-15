"""Compares the forensic reader listing with The Sleuth Kit ground truth.

Usage: python compare.py truth.tsv mine.tsv
"""
import sys


def load(path, mine):
    rows = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            start, deleted, p, h = parts[:4]
            if ":" in p or p.split("/")[-1].startswith("$") or p.startswith("$") or "/$" in p:
                continue
            key = (start, p.lower() if not mine or True else p)
            rows.setdefault(key, []).append((deleted, h, parts[4:] if mine else []))
    return rows


truth = load(sys.argv[1], False)
mine = load(sys.argv[2], True)
missing = [k for k in truth if k not in mine]
extra = [k for k in mine if k not in truth]
bad_hash = []
bad_del = []
for k, rows in truth.items():
    if k not in mine:
        continue
    t_del, t_hash, _ = rows[0]
    hashes = {m[1] for m in mine[k]}
    dels = {m[0] for m in mine[k]}
    if t_del not in dels:
        bad_del.append((k, t_del, dels))
    if t_hash != "-" and t_hash not in hashes:
        bad_hash.append((k, t_del, t_hash[:12], [h[:12] for h in hashes], [m[2] for m in mine[k]]))
print(f"verdade: {len(truth)}  meus: {len(mine)}")
print(f"faltando ({len(missing)}):", *missing[:40], sep="\n  ")
print(f"a mais ({len(extra)}):", *extra[:40], sep="\n  ")
print(f"apagado divergente ({len(bad_del)}):", *bad_del[:40], sep="\n  ")
print(f"conteúdo divergente ({len(bad_hash)}):", *bad_hash[:40], sep="\n  ")
