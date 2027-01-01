"""Recompute the alpha.3 report from paired runs using Python's standard library."""
import csv
from pathlib import Path
import random
from statistics import median


def read(name):
    with Path(__file__).with_name(name).open(newline="", encoding="ascii") as source:
        return list(csv.DictReader(source))


def pairs(rows, count):
    by_id = {(int(r["pair"]), r["version"]): r for r in rows}
    assert len(rows) == len(by_id) == 2 * count
    result = []
    for index in range(1, count+1):
        a = by_id[index, "alpha.2"]
        b = by_id[index, "alpha.3"]
        assert int(a["position"]) == 2-index % 2
        assert int(b["position"]) == 1+index % 2
        result.append((a, b))
    return result


def compare(group, field, runs, rng=None):
    old, new = zip(*((float(a[field]), float(b[field])) for a, b in runs))
    delta = 100 * (median(new)/median(old)-1)
    line = f"{group:10} {field:18} {median(old):8.2f} {median(new):8.2f} {delta:+7.2f}%"
    if rng:
        relative = [100*(y/x-1) for x, y in zip(old, new)]
        samples = sorted(median(rng.choices(relative, k=len(relative))) for _ in range(10000))
        line += f"   {median(relative):+6.2f}%  [{samples[249]:+6.2f}, {samples[9749]:+6.2f}]"
    print(line)


def main():
    mixed = pairs(read("mixed.csv"), 6)
    print("group      field               alpha.2  alpha.3    ratio     paired median, bootstrap 95% interval (%)")
    for key in list(mixed[0][0])[3:]:
        compare("mixed", key, mixed)
    rng = random.Random(0x123)
    rows = read("protocols.csv")
    assert len(rows) == 240 and all(int(r["count"]) == 100 for r in rows)
    for node in ("trojan", "anytls", "vmess", "vless", "hysteria2"):
        group = pairs([r for r in rows if r["node"] == node], 24)
        for col in ("p50_us", "p95_us", "rps"):
            compare(node, col, group, rng)


if __name__ == "__main__":
    main()
