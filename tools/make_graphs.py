"""make_graphs.py - turns the saved statistics into the report figures.

Run from the repository root after your test runs:

    python tools/make_graphs.py

It reads server/src/results/server_stats.csv (written by analysis.py) and every
client_stats.csv it finds (written by client.py), and saves PNG files and a
summary table into report_figures/.

"Number of clients" is worked out from the server data: two transfers count as
concurrent when they ran at the same time from different client connections.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
SERVER_CSV = ROOT / "server" / "src" / "results" / "server_stats.csv"
OUT = ROOT / "report_figures"
OUT.mkdir(exist_ok=True)
MIB = 1024 * 1024


def size_label(n: float) -> str:
    return f"{n / 1024**3:.0f} GB" if n >= 1024**3 else f"{n / MIB:.0f} MB"


def load_server() -> pd.DataFrame:
    df = pd.read_csv(SERVER_CSV)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


def transfers_with_concurrency(df: pd.DataFrame) -> pd.DataFrame:
    ok = df["status"].astype(str).isin(["200", "201"])
    t = df[df["operation"].isin(["upload", "download"]) & ok].copy()
    t["end"] = t["timestamp"]
    t["start"] = t["end"] - pd.to_timedelta(t["duration_s"], unit="s")
    clients = []
    for i, row in t.iterrows():
        overlap = t[(t["client"] != row["client"]) & (t["start"] < row["end"]) & (t["end"] > row["start"])]
        clients.append(1 + overlap["client"].nunique())
    t["clients"] = clients
    t["size"] = t["size_bytes"].apply(size_label)
    return t


def sort_sizes(labels):
    return sorted(labels, key=lambda s: float(s.split()[0]) * (1024 if s.endswith("GB") else 1))


def bar_by_size(t: pd.DataFrame, value: str, ylabel: str, title: str, fname: str) -> None:
    single = t[t["clients"] == 1]
    if single.empty:
        print(f"skipped {fname}: no single-client transfers")
        return
    pivot = single.pivot_table(index="size", columns="operation", values=value, aggfunc="mean")
    pivot = pivot.loc[sort_sizes(pivot.index)]
    ax = pivot.plot(kind="bar", figsize=(7, 4.2), rot=0)
    ax.set_xlabel("File size")
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(OUT / fname, dpi=200)
    plt.close()
    print("saved", OUT / fname)


def concurrency_chart(t: pd.DataFrame) -> None:
    if t.empty or t["clients"].max() < 2:
        print("skipped fig3: no two-client (simultaneous) transfers found")
        return
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2), sharey=True)
    for ax, op in zip(axes, ["upload", "download"]):
        sub = t[t["operation"] == op]
        pivot = sub.pivot_table(index="size", columns="clients", values="mb_per_s", aggfunc="mean")
        if pivot.empty:
            continue
        pivot = pivot.loc[sort_sizes(pivot.index)]
        pivot.columns = [f"{c} client{'s' if c > 1 else ''} active" for c in pivot.columns]
        pivot.plot(kind="bar", ax=ax, rot=0)
        ax.set_title(f"{op.capitalize()} speed per transfer")
        ax.set_xlabel("File size")
        ax.grid(axis="y", alpha=0.3)
    axes[0].set_ylabel("MB/s (per transfer)")
    plt.tight_layout()
    plt.savefig(OUT / "fig3_one_vs_two_clients.png", dpi=200)
    plt.close()
    print("saved", OUT / "fig3_one_vs_two_clients.png")


def response_chart(df: pd.DataFrame) -> None:
    r = df[df["response_time_s"].notna()].copy()
    r["ms"] = r["response_time_s"] * 1000
    avg = r.groupby("operation")["ms"].mean().sort_values()
    ax = avg.plot(kind="barh", figsize=(7, 3.6))
    ax.set_xlabel("Average server response time (ms)")
    ax.set_ylabel("Command")
    ax.set_title("Server response time by command")
    ax.grid(axis="x", alpha=0.3)
    plt.tight_layout()
    plt.savefig(OUT / "fig4_response_time.png", dpi=200)
    plt.close()
    print("saved", OUT / "fig4_response_time.png")


def summary_table(df: pd.DataFrame, t: pd.DataFrame) -> None:
    rows = []
    for (op, size, clients), g in t.groupby(["operation", "size", "clients"]):
        rows.append({"operation": op, "file_size": size, "clients_active": clients,
                     "transfers": len(g), "avg_time_s": round(g["duration_s"].mean(), 3),
                     "avg_MB_per_s": round(g["mb_per_s"].mean(), 1)})
    table = pd.DataFrame(rows)
    table.to_csv(OUT / "summary_table.csv", index=False)
    print("\nTransfer summary (paste into the report):")
    print(table.to_string(index=False))
    resp = (df.groupby("operation")["response_time_s"].agg(["count", "mean", "max"]) * [1, 1000, 1000]).round(3)
    resp.columns = ["commands", "avg_response_ms", "max_response_ms"]
    resp["commands"] = resp["commands"].astype(int)
    resp.to_csv(OUT / "response_times.csv")
    print("\nResponse times:")
    print(resp.to_string())


if __name__ == "__main__":
    if not SERVER_CSV.exists():
        raise SystemExit(f"{SERVER_CSV} not found - run the server and do some transfers first")
    df = load_server()
    t = transfers_with_concurrency(df)
    bar_by_size(t, "duration_s", "Transfer time (s)", "Transfer time by file size (1 client)", "fig1_transfer_time_by_size.png")
    bar_by_size(t, "mb_per_s", "Speed (MB/s)", "Transfer speed by file size (1 client)", "fig2_speed_by_size.png")
    concurrency_chart(t)
    response_chart(df)
    summary_table(df, t)
