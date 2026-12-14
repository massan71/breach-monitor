"""24-hour forecast: what the public data says is likely to happen in the next 24 hours.

Standard library only. Every number comes from the collected data, and every forecast carries a reliability
percentage measured on the past (backtest), never a guess:

- Ransomware victims (total): an ensemble of seven methods (seasonal naive, 7-day mean, 7-day median, EWMA,
  damped Holt trend, weekday-adjusted EWMA, decayed Gamma-Poisson), weighted by their backtest error.
  The range comes from a negative binomial fitted to the backtest errors, checked against a residual bootstrap.
  Trend: Mann-Kendall test, Theil-Sen slope, week-over-week Poisson rate test. Anomaly: robust z-score.
- Groups, countries, sectors: chance of at least one new victim in the next 24 hours from three models
  (decayed Beta-Binomial, two-state Markov chain, Gamma-Poisson), pooled with weights from their Brier scores.
- CISA KEV additions: weekday Beta-Binomial and Gamma-Poisson on the full catalogue history.
- CVEs: EPSS (FIRST.org) 30-day exploitation probability converted to 24 hours with a constant hazard.
- Other volumes (IoCs, phishing, advisories, news): the same ensemble, when there are enough days.
"""
import datetime as dt
import math
import random
from collections import Counter, defaultdict

DAY = dt.timedelta(days=1)


def _dt(s):
    if not s:
        return None
    try:
        d = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        try:
            d = dt.datetime.strptime(str(s)[:10], "%Y-%m-%d")
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def _iso(d):
    return d.astimezone(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def windows(times, now, n):
    """Counts in n rolling 24-hour windows ending at now (oldest first). Window i ends at now - (n-1-i) days."""
    out = [0] * n
    for t in times:
        k = int((now - t).total_seconds() // 86400)
        if 0 <= k < n and t <= now:
            out[n - 1 - k] += 1
    return out


def _mean(x):
    return sum(x) / len(x) if x else 0.0


def _median(x):
    s = sorted(x)
    n = len(s)
    if not n:
        return 0.0
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def _quantile(x, q):
    s = sorted(x)
    if not s:
        return 0.0
    p = (len(s) - 1) * q
    lo, hi = int(math.floor(p)), int(math.ceil(p))
    return s[lo] + (s[hi] - s[lo]) * (p - lo)


# ---------- point forecasters: y = counts of past 24h windows (oldest first), wd = weekday of each window,
# ---------- target_wd = weekday of the window to forecast. Each returns the expected count.

def m_seasonal_naive(y, wd, twd):
    return float(y[-7]) if len(y) >= 7 else float(y[-1])


def m_mean7(y, wd, twd):
    return _mean(y[-7:])


def m_median7(y, wd, twd):
    return float(_median(y[-7:]))


def m_ewma(y, wd, twd, a=0.3):
    s = y[0]
    for v in y[1:]:
        s = a * v + (1 - a) * s
    return s


def m_holt(y, wd, twd, a=0.3, b=0.1, phi=0.8):
    """Damped Holt linear trend."""
    if len(y) < 3:
        return _mean(y)
    lvl, tr = y[0], y[1] - y[0]
    for v in y[1:]:
        last = lvl
        lvl = a * v + (1 - a) * (lvl + phi * tr)
        tr = b * (lvl - last) + (1 - b) * phi * tr
    return max(0.0, lvl + phi * tr)


def weekday_factors(y, wd, shrink=3.0):
    """Multiplicative weekday factors, shrunk toward 1 when a weekday has few observations."""
    m = _mean(y) or 1.0
    by = defaultdict(list)
    for v, w in zip(y, wd):
        by[w].append(v)
    return {w: (len(v) * (_mean(v) / m) + shrink) / (len(v) + shrink) for w, v in by.items()}


def m_weekday_ewma(y, wd, twd):
    f = weekday_factors(y, wd)
    adj = [v / max(f.get(w, 1.0), 0.2) for v, w in zip(y, wd)]
    return m_ewma(adj, wd, twd) * f.get(twd, 1.0)


def m_gamma_poisson(y, wd, twd, half_life=5.0):
    """Posterior mean of a Poisson rate with a Gamma prior (the whole-period mean, weight of 2 days)
    and exponentially decayed observations."""
    n = len(y)
    w = [0.5 ** ((n - 1 - i) / half_life) for i in range(n)]
    a0, b0 = 2.0 * (_mean(y) or 0.1), 2.0
    return (a0 + sum(wi * v for wi, v in zip(w, y))) / (b0 + sum(w))


METHODS = [("Seasonal naive (same weekday last week)", m_seasonal_naive), ("7-day mean", m_mean7),
           ("7-day median", m_median7), ("Exponential smoothing (EWMA)", m_ewma), ("Damped Holt trend", m_holt),
           ("Weekday-adjusted EWMA", m_weekday_ewma), ("Bayesian Gamma-Poisson", m_gamma_poisson)]


# ---------- negative binomial ----------

def nb_pmf_list(mu, r, maxk=None):
    """P(X=k) for k=0..maxk, negative binomial with mean mu and size r (Poisson when r is None)."""
    mu = max(mu, 1e-6)
    maxk = maxk or int(mu * 6 + 30)
    out = []
    if r is None:
        for k in range(maxk + 1):
            out.append(math.exp(-mu + k * math.log(mu) - math.lgamma(k + 1)))
    else:
        p = r / (r + mu)
        for k in range(maxk + 1):
            out.append(math.exp(math.lgamma(k + r) - math.lgamma(r) - math.lgamma(k + 1) + r * math.log(p) + k * math.log(1 - p)))
    return out


def nb_quantile(pmf, q):
    c = 0.0
    for k, p in enumerate(pmf):
        c += p
        if c >= q:
            return k
    return len(pmf) - 1


def nb_sf(pmf, k):
    """P(X > k)."""
    return max(0.0, 1.0 - sum(pmf[:max(0, int(k)) + 1]))


def fit_size(preds, actual):
    """Method-of-moments NB size from forecast errors: var = mu + mu^2/r."""
    if len(preds) < 4:
        return None
    mu = _mean(preds)
    var = _mean([(a - p) ** 2 for a, p in zip(actual, preds)])
    if var <= mu or mu <= 0:
        return None
    return max(0.3, mu * mu / (var - mu))


# ---------- trend tests ----------

def _norm_sf(z):
    return 0.5 * math.erfc(z / math.sqrt(2))


def mann_kendall(x):
    n = len(x)
    if n < 4:
        return 0.0, 1.0
    s = sum((1 if x[j] > x[i] else -1 if x[j] < x[i] else 0) for i in range(n) for j in range(i + 1, n))
    ties = Counter(x)
    var = (n * (n - 1) * (2 * n + 5) - sum(t * (t - 1) * (2 * t + 5) for t in ties.values())) / 18
    if var <= 0:
        return 0.0, 1.0
    z = (s - 1) / math.sqrt(var) if s > 0 else (s + 1) / math.sqrt(var) if s < 0 else 0.0
    return z, 2 * _norm_sf(abs(z))


def theil_sen(x):
    sl = [(x[j] - x[i]) / (j - i) for i in range(len(x)) for j in range(i + 1, len(x))]
    return _median(sl) if sl else 0.0


def rate_test(cur, prev):
    """Two-sided p-value that two Poisson counts over equal periods share the same rate (conditional binomial)."""
    n = cur + prev
    if n == 0:
        return 1.0
    pk = [math.exp(math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + n * math.log(0.5)) for k in range(n + 1)]
    obs = pk[cur]
    return min(1.0, sum(p for p in pk if p <= obs * (1 + 1e-9)))


def trend_label(p, cur, prev):
    if p < 0.05:
        return "rising" if cur > prev else "falling"
    if cur > prev * 1.25 and cur - prev >= 3:
        return "slightly rising"
    if prev > cur * 1.25 and prev - cur >= 3:
        return "slightly falling"
    return "stable"


# ---------- series forecast with backtest ----------

def forecast_series(y, wd, twd, min_train=7, max_bt=21, seed=7):
    """Ensemble forecast of the next window. Backtest: rolling origin over the last max_bt windows."""
    n = len(y)
    bt = list(range(max(min_train, n - max_bt), n))
    errs = {name: [] for name, _ in METHODS}
    preds = {name: [] for name, _ in METHODS}
    for t in bt:
        for name, f in METHODS:
            p = f(y[:t], wd[:t], wd[t])
            preds[name].append(p)
            errs[name].append(abs(p - y[t]))
    mae = {k: _mean(v) for k, v in errs.items()} if bt else {k: 1.0 for k in errs}
    inv = {k: 1.0 / max(v, 0.5) for k, v in mae.items()}
    tot = sum(inv.values())
    weights = {k: v / tot for k, v in inv.items()}
    # ensemble backtest (same weights; small look-ahead in the weights only)
    ens_bt = [sum(weights[k] * preds[k][i] for k in weights) for i in range(len(bt))]
    act = [y[t] for t in bt]
    naive = [y[t - 1] for t in bt]
    r = fit_size(ens_bt, act)
    point = {name: f(y, wd, twd) for name, f in METHODS}
    mu = max(0.0, sum(weights[k] * point[k] for k in weights))
    pmf = nb_pmf_list(mu, r)
    lo80, hi80, lo95, hi95 = (nb_quantile(pmf, q) for q in (0.10, 0.90, 0.025, 0.975))
    # coverage of the NB range in the backtest
    cov80 = cov95 = 0
    for p, a in zip(ens_bt, act):
        pm = nb_pmf_list(p, r)
        cov80 += nb_quantile(pm, 0.10) <= a <= nb_quantile(pm, 0.90)
        cov95 += nb_quantile(pm, 0.025) <= a <= nb_quantile(pm, 0.975)
    # residual bootstrap (Monte Carlo) as a cross-check of the range
    rnd = random.Random(seed)
    ratios = [(a + 0.5) / (p + 0.5) for p, a in zip(ens_bt, act)] or [1.0]
    sims = sorted(max(0.0, (mu + 0.5) * rnd.choice(ratios) - 0.5) for _ in range(4000))
    mae_ens = _mean([abs(p - a) for p, a in zip(ens_bt, act)])
    mae_naive = _mean([abs(p - a) for p, a in zip(naive, act)])
    within_25 = _mean([1.0 if abs(p - a) <= max(2, 0.25 * a) else 0.0 for p, a in zip(ens_bt, act)])
    return {
        "mean": round(mu, 1), "median": nb_quantile(pmf, 0.5), "lo80": lo80, "hi80": hi80, "lo95": lo95, "hi95": hi95,
        "bootstrap80": [round(_quantile(sims, 0.10)), round(_quantile(sims, 0.90))],
        "dispersion": round(r, 2) if r else None, "pmf": pmf,
        "methods": sorted([{"name": k, "pred": round(point[k], 1), "mae": round(mae[k], 1), "weight": round(weights[k], 3)} for k in weights],
                          key=lambda m: -m["weight"]),
        "backtest": {"n": len(bt), "mae": round(mae_ens, 1), "mae_naive": round(mae_naive, 1),
                     "skill": round(1 - mae_ens / mae_naive, 2) if mae_naive else None,
                     "coverage80": round(cov80 / len(bt), 2) if bt else None, "coverage95": round(cov95 / len(bt), 2) if bt else None,
                     "within25": round(within_25, 2) if bt else None},
    }


def reliability_total(bt, track=None):
    """Reliability % of a count forecast: share of past forecasts whose actual value fell in the 80% range,
    blended with the live track record once there is one (weight grows with the number of scored forecasts)."""
    parts = []
    if bt.get("coverage80") is not None and (bt.get("n") or 0) >= 5:
        parts.append((bt["coverage80"], bt["n"]))
    if track and track.get("n"):
        parts.append((track["coverage80"], track["n"] * 2))
    if not parts:
        return None
    # Laplace smoothing: few checks pull the figure toward 50% instead of claiming 0% or 100%
    return round(100 * (sum(c * n for c, n in parts) + 1) / (sum(n for _, n in parts) + 2))


# ---------- entities (groups, countries, sectors): chance of at least one new victim ----------

def _entity_models(a, c, half_life=4.0):
    """a: active flags per past window (0/1), c: counts per window. Returns (beta, markov, poisson) P(>=1 next)."""
    n = len(a)
    w = [0.5 ** ((n - 1 - i) / half_life) for i in range(n)]
    beta = (1 + sum(wi * ai for wi, ai in zip(w, a))) / (2 + sum(w))
    t = Counter((a[i], a[i + 1]) for i in range(n - 1))
    s = a[-1]
    markov = (t[(s, 1)] + 1) / (t[(s, 0)] + t[(s, 1)] + 2)
    lam = m_gamma_poisson(c, None, None, half_life=half_life)
    poisson = 1 - math.exp(-lam)
    return beta, markov, poisson, lam


def entity_forecast(rows, field, now, n=30, top=10, bt_days=14, min_total=3):
    """Per entity (group/country/sector) probability of at least one new victim in the next 24 hours."""
    times = defaultdict(list)
    for v in rows:
        k = v.get(field)
        t = _dt(v.get("date"))
        if k and k not in ("N/A", "Unknown", "Not Found", "Other", "") and t:
            times[k].append(t)
    series = {k: windows(ts, now, n + bt_days) for k, ts in times.items()}
    series = {k: s for k, s in series.items() if sum(s) >= min_total}
    # backtest: Brier score of each model over the last bt_days windows
    brier = {"beta": [], "markov": [], "poisson": [], "clim": []}
    hits = defaultdict(list)
    for k, s in series.items():
        for t in range(len(s) - bt_days, len(s)):
            past = s[t - n:t]
            if sum(past) == 0:
                continue
            a = [1 if x else 0 for x in past]
            b, m, p, _ = _entity_models(a, past)
            y = 1 if s[t] else 0
            for name, pr in (("beta", b), ("markov", m), ("poisson", p), ("clim", _mean(a))):
                brier[name].append((pr - y) ** 2)
            hits[k].append((b, m, p, y))
    bs = {k: _mean(v) for k, v in brier.items() if v}
    inv = {k: 1 / max(bs.get(k, 0.25), 0.01) for k in ("beta", "markov", "poisson")}
    tot = sum(inv.values())
    wts = {k: v / tot for k, v in inv.items()}
    pooled = []
    correct = []
    per = {}
    for k, h in hits.items():
        ok = 0
        for b, m, p, y in h:
            q = wts["beta"] * b + wts["markov"] * m + wts["poisson"] * p
            pooled.append((q - y) ** 2)
            ok += (q >= 0.5) == (y == 1)
            correct.append((q >= 0.5) == (y == 1))
        per[k] = (ok, len(h))
    out = []
    for k, s in series.items():
        past = s[bt_days:]
        if sum(past[-14:]) == 0:
            continue
        a = [1 if x else 0 for x in past]
        b, m, p, lam = _entity_models(a, past)
        q = wts["beta"] * b + wts["markov"] * m + wts["poisson"] * p
        cur, prev = sum(past[-7:]), sum(past[-14:-7])
        pv = rate_test(cur, prev)
        ok, nh = per.get(k, (0, 0))
        last = max(times[k])
        out.append({"name": k, "p": round(q, 3), "expected": round(lam, 1), "d7": cur, "prev7": prev,
                    "trend": trend_label(pv, cur, prev), "trend_p": round(pv, 3),
                    "models": {"beta": round(b, 3), "markov": round(m, 3), "poisson": round(p, 3)},
                    "active_days30": sum(a), "last": _iso(last),
                    "reliability": round(100 * (ok + 1) / (nh + 2)) if nh else None, "backtest_n": nh})
    out.sort(key=lambda x: (-x["p"], -x["expected"]))
    meta = {"brier": round(_mean(pooled), 3) if pooled else None, "brier_climatology": round(bs["clim"], 3) if "clim" in bs else None,
            "brier_models": {k: round(v, 3) for k, v in bs.items() if k != "clim"}, "weights": {k: round(v, 2) for k, v in wts.items()},
            "accuracy": round(100 * _mean([1.0 if c else 0.0 for c in correct])) if correct else None, "n": len(pooled)}
    if meta["brier"] is not None and meta["brier_climatology"]:
        meta["skill"] = round(1 - meta["brier"] / meta["brier_climatology"], 2)
    return out[:top], meta


def emerging_groups(rows, now, days=7, min_posts=2, known=()):
    """Groups whose first post in the whole baseline is in the last `days` days and that have no profile yet."""
    known = {k.lower() for k in known}
    first = {}
    cnt = Counter()
    for v in rows:
        g, t = v.get("group"), _dt(v.get("date"))
        if not g or not t:
            continue
        first[g] = min(first.get(g, t), t)
        if t >= now - days * DAY:
            cnt[g] += 1
    return sorted([{"name": g, "first": _iso(first[g]), "d7": cnt[g]} for g in cnt
                   if first[g] >= now - days * DAY and cnt[g] >= min_posts and g.lower() not in known], key=lambda x: -x["d7"])[:8]


# ---------- CISA KEV additions ----------

def kev_forecast(kev_all, now, days=182):
    """Chance that CISA adds at least one CVE to KEV in the next 24 hours, by weekday of the target day."""
    by_day = Counter()
    for k in kev_all.values():
        d = _dt(k.get("date"))
        if d and now - days * DAY <= d <= now:
            by_day[d.date()] += 1
    if not by_day:
        return None
    start = (now - days * DAY).date()
    hist = [(start + dt.timedelta(days=i)) for i in range(days)]
    target = (now + dt.timedelta(hours=12)).date()
    twd = target.weekday()
    same = [by_day.get(d, 0) for d in hist if d.weekday() == twd]
    # decayed Beta-Binomial on "any addition", Gamma-Poisson on the count
    m = len(same)
    w = [0.5 ** ((m - 1 - i) / 8) for i in range(m)]
    p_any = (1 + sum(wi * (1 if c else 0) for wi, c in zip(w, same))) / (2 + sum(w))
    lam = (1 + sum(wi * c for wi, c in zip(w, same))) / (1 + sum(w))
    # backtest the same rule on the last 8 weeks of every weekday
    ok = n = 0
    for i, d in enumerate(hist[-56:]):
        prior = [by_day.get(x, 0) for x in hist if x.weekday() == d.weekday() and x < d][-26:]
        if len(prior) < 4:
            continue
        mm = len(prior)
        ww = [0.5 ** ((mm - 1 - j) / 8) for j in range(mm)]
        p = (1 + sum(wi * (1 if c else 0) for wi, c in zip(ww, prior))) / (2 + sum(ww))
        ok += (p >= 0.5) == (by_day.get(d, 0) > 0)
        n += 1
    wd_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    prof = {wd_names[i]: round(_mean([by_day.get(d, 0) for d in hist if d.weekday() == i]), 2) for i in range(7)}
    return {"p_any": round(p_any, 3), "expected": round(lam, 1), "weekday": wd_names[twd], "days_used": days,
            "by_weekday": prof, "reliability": round(100 * (ok + 1) / (n + 2)) if n else None, "backtest_n": n,
            "last30": sum(c for d, c in by_day.items() if d >= (now - 30 * DAY).date())}


# ---------- EPSS: 30-day probability -> next 24 hours ----------

def epss_24h(cves, epss, n=10):
    """EPSS gives P(exploitation activity in the next 30 days). Assuming a constant daily hazard,
    P(24h) = 1 - (1 - P30)^(1/30)."""
    out = []
    for c in cves:
        e = epss.get(c["cve"])
        if not e or e[0] is None:
            continue
        p30 = min(max(float(e[0]), 0.0), 0.999999)
        out.append(dict(c, epss=round(p30, 4), epss_pct=e[1], p24=round(1 - (1 - p30) ** (1 / 30), 4)))
    out.sort(key=lambda x: -x["p24"])
    return out[:n]


# ---------- live track record ----------

def score_log(log, base_times, now, days=30):
    """Score the forecasts made in earlier runs whose 24 hours are over: coverage of the 80% range, error,
    and the Brier score of the group probabilities."""
    done = []
    brier = []
    for e in log:
        m, end = _dt(e.get("made")), _dt(e.get("end"))
        if not m or not end or end > now or end < now - days * DAY:
            continue
        actual = sum(1 for t in base_times if m <= t < end)
        e["actual"] = actual
        done.append(e)
        for g, p in (e.get("groups") or {}).items():
            y = 1 if any(m <= t < end for t in base_times.get_group(g)) else 0
            brier.append((p - y) ** 2)
    if not done:
        return {"n": 0}
    return {"n": len(done), "since": min(e["made"] for e in done),
            "coverage80": round(_mean([1.0 if e["lo80"] <= e["actual"] <= e["hi80"] else 0.0 for e in done]), 2),
            "mae": round(_mean([abs(e["mean"] - e["actual"]) for e in done]), 1),
            "brier_groups": round(_mean(brier), 3) if brier else None}


class Times(list):
    """Victim timestamps with a per-group index, for scoring."""
    def __init__(self, rows):
        super().__init__()
        self.g = defaultdict(list)
        for v in rows:
            t = _dt(v.get("date"))
            if t:
                self.append(t)
                if v.get("group"):
                    self.g[v["group"]].append(t)

    def get_group(self, g):
        return self.g.get(g, [])


# ---------- main entry ----------

def build(base, now, kev_all=None, epss=None, cve_pool=None, volumes=None, log=None, source="", n=30, known=()):
    """base: victim rows with date/group/country/sector. Returns (forecast dict, updated log)."""
    rows = [v for v in base if _dt(v.get("date"))]
    times = Times(rows)
    span = (now - min(times)).days + 1 if times else 0
    n = max(8, min(n, span))
    y = windows(times, now, n)
    ends = [now - (n - 1 - i) * DAY for i in range(n)]
    wd = [(e - dt.timedelta(hours=12)).weekday() for e in ends]  # weekday of each window's middle
    twd = (now + dt.timedelta(hours=12)).weekday()
    f = forecast_series(y, wd, twd)
    pmf = f.pop("pmf")
    avg = _mean(y)
    last = y[-1]
    sd = math.sqrt(_mean([(v - avg) ** 2 for v in y])) or 1.0
    mad = _median([abs(v - _median(y)) for v in y]) * 1.4826 or sd
    z = (last - _median(y)) / mad
    spike_thr = math.ceil(_quantile(y, 0.9))
    mk_z, mk_p = mann_kendall(y[-14:])
    cur, prev = sum(y[-7:]), sum(y[-14:-7])
    wpv = rate_test(cur, prev)
    track = score_log(log or [], times, now)
    f.update({
        "last24": last, "avg": round(avg, 1), "days_used": n, "weekday": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][twd],
        "weekday_factor": round(weekday_factors(y, wd).get(twd, 1.0), 2),
        "p_above_last24": round(nb_sf(pmf, last), 3), "p_above_avg": round(nb_sf(pmf, math.floor(avg)), 3),
        "p_spike": round(nb_sf(pmf, spike_thr - 1), 3), "spike_threshold": spike_thr,
        "anomaly": {"z": round(z, 2), "label": "unusually high" if z >= 2 else "unusually low" if z <= -2 else "normal"},
        "trend": {"mann_kendall_z": round(mk_z, 2), "mann_kendall_p": round(mk_p, 3), "theil_sen_per_day": round(theil_sen(y[-14:]), 2),
                  "week": [cur, prev], "week_p": round(wpv, 3), "label": trend_label(min(mk_p, wpv), cur, prev)},
        "series": [[_iso(e), v] for e, v in zip(ends[-14:], y[-14:])],
        "track": track,
    })
    f["reliability"] = reliability_total(f["backtest"], track)
    groups, gmeta = entity_forecast(rows, "group", now, n=n, top=10)
    countries, cmeta = entity_forecast(rows, "country", now, n=n, top=6)
    sectors, smeta = entity_forecast(rows, "sector", now, n=n, top=6)
    out = {"made": _iso(now), "start": _iso(now), "end": _iso(now + DAY), "source": source, "ransomware": f,
           "groups": groups, "groups_meta": gmeta, "countries": countries, "countries_meta": cmeta,
           "sectors": sectors, "sectors_meta": smeta, "emerging": emerging_groups(rows, now, known=known)}
    if kev_all:
        out["kev"] = kev_forecast(kev_all, now)
    if epss and cve_pool:
        out["epss24"] = epss_24h(cve_pool, epss)
    vols = []
    for kind, items in (volumes or {}).items():
        ts = [t for t in (_dt(i.get("date")) for i in items) if t and t <= now]
        if not ts:
            continue
        span_v = (now - min(ts)).days
        if span_v < 6:
            continue
        nv = min(span_v, 30)
        yv = windows(ts, now, nv)
        if sum(yv[:-1]) == 0:
            continue
        ev = [now - (nv - 1 - i) * DAY for i in range(nv)]
        fv = forecast_series(yv, [(e - dt.timedelta(hours=12)).weekday() for e in ev], twd, min_train=4, max_bt=14)
        fv.pop("pmf")
        vols.append({"kind": kind, "mean": fv["mean"], "lo80": fv["lo80"], "hi80": fv["hi80"], "last24": yv[-1],
                     "days_used": nv, "reliability": reliability_total(fv["backtest"]), "backtest_n": fv["backtest"]["n"]})
    out["volumes"] = vols
    # log this run (one entry per hour) for the live track record
    log = [e for e in (log or []) if _dt(e.get("made")) and _dt(e["made"]) >= now - 35 * DAY]
    key = _iso(now)[:13]
    log = [e for e in log if e["made"][:13] != key]
    log.append({"made": _iso(now), "end": _iso(now + DAY), "mean": f["mean"], "lo80": f["lo80"], "hi80": f["hi80"],
                "groups": {g["name"]: g["p"] for g in groups}})
    return out, log
