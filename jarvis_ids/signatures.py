from __future__ import annotations

import pandas as pd


def apply_allowlist(events: pd.DataFrame, allowlist_src: list[str]) -> pd.DataFrame:
    if not allowlist_src:
        return events
    return events[~events["src_ip"].isin(allowlist_src)].reset_index(drop=True)


def signature_hits(
    events: pd.DataFrame,
    windows: pd.DataFrame,
    suspicious_ports: list[int],
    window: str = "5min",
) -> pd.Series:
    hits = []
    suspicious = set(int(port) for port in suspicious_ports)
    timed = windows["window_start"].notna().all() if "window_start" in windows.columns else False
    framed = events.copy()
    if timed:
        framed["window_start"] = framed["timestamp"].dt.floor(window)

    for row in windows.itertuples(index=False):
        mask = framed["src_ip"] == row.src_ip
        if timed:
            mask = mask & (framed["window_start"] == row.window_start)
        ports = set(framed.loc[mask, "port"].astype(int))
        matched = sorted(ports.intersection(suspicious))
        hits.append(",".join(str(port) for port in matched))
    return pd.Series(hits, index=windows.index)
