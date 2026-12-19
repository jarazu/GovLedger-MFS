"""
Standalone CLI benchmark runner for GovLedger-MFS using real-time PaySim dataset rows.
Outputs console summary + data/realtime_benchmark_results.csv for thesis Chapter 4 tables.
"""

from __future__ import annotations

import csv
import math
import time
from pathlib import Path

from app.consortium_ledger import GovLedgerConsortium
from app.dataset_adapter import DATA_DIR, ensure_sample_dataset, stream_paysim_records


def main() -> None:
    csv_path = ensure_sample_dataset()
    batch_sizes = [100, 500, 1000, 2500]
    out_csv = DATA_DIR / "realtime_benchmark_results.csv"

    print(f"GovLedger-MFS Real-Time Dataset Benchmark | Dataset: {csv_path.name}")
    print("-" * 105)
    print(
        f"{'Batch N':>8} | {'Committed':>9} | {'AML/Bal Rej':>11} | {'Avg Crypto(ms)':>14} | "
        f"{'P95(ms)':>9} | {'Seal(ms)':>9} | {'Time(s)':>8} | {'TPS':>10}"
    )
    print("-" * 105)

    rows_out = []
    for n in batch_sizes:
        bench_db = DATA_DIR / "_cli_bench.db"
        if bench_db.exists():
            bench_db.unlink()
        engine = GovLedgerConsortium(db_path=bench_db, batch_size=n)
        try:
            records = list(stream_paysim_records(csv_path, max_rows=n))
            crypto_times = []
            t0 = time.perf_counter()
            for rec in records:
                res = engine.process_transaction(rec, auto_commit_block=False)
                crypto_times.append(res["transaction"]["crypto_ms"])
            blk = engine.commit_pending_block()
            elapsed = time.perf_counter() - t0

            crypto_sorted = sorted(crypto_times)
            avg_ms = sum(crypto_sorted) / len(crypto_sorted)
            p95_ms = crypto_sorted[min(len(crypto_sorted) - 1, int(math.ceil(0.95 * len(crypto_sorted))) - 1)]
            seal_ms = blk["seal_time_ms"] if blk else 0.0
            tps = len(records) / elapsed if elapsed > 0 else 0.0

            print(
                f"{n:8d} | {engine.total_committed:9d} | {engine.total_rejected:11d} | {avg_ms:14.4f} | "
                f"{p95_ms:9.4f} | {seal_ms:9.4f} | {elapsed:8.4f} | {tps:10.2f}"
            )
            rows_out.append(
                [
                    n,
                    engine.total_committed,
                    engine.total_rejected,
                    round(avg_ms, 4),
                    round(p95_ms, 4),
                    round(seal_ms, 4),
                    round(elapsed, 4),
                    round(tps, 2),
                ]
            )
        finally:
            engine.close()
            if bench_db.exists():
                bench_db.unlink()
            for ext in ("-wal", "-shm"):
                p = Path(str(bench_db) + ext)
                if p.exists():
                    p.unlink()

    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "BatchSize",
                "Committed",
                "RejectedAMLOrBalance",
                "AvgCryptoLatencyMs",
                "P95CryptoLatencyMs",
                "MerkleAndBBSealMs",
                "TotalBatchTimeSec",
                "ThroughputTPS",
            ]
        )
        w.writerows(rows_out)
    print("-" * 105)
    print(f"Saved CSV results -> {out_csv}")


if __name__ == "__main__":
    main()
