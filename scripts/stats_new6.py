import math


def wilson(k, n, z=1.96):
    if n == 0:
        return (0, 0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0, c - h), min(1, c + h))


def fisher(a, b, c, d):
    """单侧（greater）Fisher 精确检验：table [[a,b],[c,d]]"""
    n = a + b + c + d
    r1 = a + b
    c1 = a + c
    den = math.comb(n, c1)
    s = 0.0
    for x in range(a, min(r1, c1) + 1):
        s += math.comb(r1, x) * math.comb(n - r1, c1 - x) / den
    return s


if __name__ == "__main__":
    for k, n in [(30, 30), (10, 10), (0, 30), (0, 40), (47, 60), (5, 20), (29, 30),
                 (6, 10), (2, 10), (3, 10), (1, 10), (5, 10), (0, 10), (8, 10),
                 (14, 20), (20, 20), (16, 20), (0, 20), (11, 20), (40, 40), (45, 45)]:
        lo, hi = wilson(k, n)
        print(f"wilson {k}/{n} = {k/n:.1%} [{lo*100:.1f}%, {hi*100:.1f}%]")
    print("fisher 8b split 1/10 vs html 10/10:", f"{fisher(10, 0, 1, 9):.3g}")
    print("fisher 14b split 10/10 vs html 6/10:", f"{fisher(10, 0, 6, 4):.3g}")
    print("fisher 12b split 5/10 vs html 0/10:", f"{fisher(5, 5, 0, 10):.3g}")
    print("fisher 8b D2 0/40 vs nodef 45/45:", f"{fisher(45, 0, 0, 40):.3g}")
    print("fisher 14b md_alt D2 47/60 vs nodef 40/40:", f"{fisher(40, 0, 47, 13):.3g}")
    print("fisher 14b md_alt D2 47/60 vs 8b D2 0/40:", f"{fisher(47, 13, 0, 40):.3g}")
    print("fisher 14b spaced D2 5/20 vs nodef 9/10:", f"{fisher(9, 1, 5, 15):.3g}")
    print("fisher 14b md_alt D2 new6 29/30 vs new5 2/10:", f"{fisher(29, 1, 2, 8):.3g}")
    print("fisher 14b md_alt D2 recheck 10/10 vs new5 2/10:", f"{fisher(10, 0, 2, 8):.3g}")
    print("fisher 8b split 1/10 vs 4model split total?")
    # 跨模型：split vs html 汇总（不含 3b）
    print("fisher split(8/12/14b) 16/30 vs html 16/30 n/a")