"""
GovLedger-MFS Real-Time Streaming API & Supervisory WebSocket Server.

Serves:
- REST endpoints for dataset replay, manual USSD/App transfer submission,
  block & Merkle receipt verification, CSV dataset upload, and N=100..2500 benchmarks
- WebSocket /ws/live pushing live TPS, latency, transactions, AML flags, and sealed blocks
- Live Supervisory Audit UI at GET /
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.consortium_ledger import GovLedgerConsortium
from app.dataset_adapter import (
    DATA_DIR,
    ensure_sample_dataset,
    fetch_live_usd_bdt_rate,
    list_available_datasets,
    resolve_dataset_path,
    stream_paysim_records,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

ledger = GovLedgerConsortium()
ws_clients: Set[WebSocket] = set()

stream_state: Dict[str, Any] = {
    "running": False,
    "dataset": "bd_mfs_paysim_sample.csv",
    "target_tps": 250,
    "max_rows": 2500,
    "streamed_rows": 0,
    "current_tps": 0.0,
    "fx_usd_bdt": 120.50,
    "fx_source": "cached:BB-reference",
    "task": None,
}


class StreamStartRequest(BaseModel):
    dataset: Optional[str] = None
    target_tps: int = Field(default=250, ge=10, le=5000)
    max_rows: int = Field(default=2500, ge=50, le=100000)
    batch_size: int = Field(default=100, ge=10, le=2500)
    reset_before_start: bool = True


class ManualTxRequest(BaseModel):
    sender: str = Field(default="C8801711001", min_length=3)
    receiver: str = Field(default="M8801822001", min_length=3)
    amount: float = Field(..., gt=0)
    tx_type: str = Field(default="TRANSFER")
    operator: str = Field(default="bKash")
    channel: str = Field(default="USSD (*247#)")


class VerifyMerkleRequest(BaseModel):
    tx_id: str
    tampered_amount: Optional[float] = None


class BenchmarkRequest(BaseModel):
    dataset: Optional[str] = None
    batch_sizes: List[int] = Field(default_factory=lambda: [100, 500, 1000, 2500])


async def broadcast_snapshot(event_type: str = "tick", extra: Optional[Dict[str, Any]] = None) -> None:
    if not ws_clients:
        return
    payload = {
        "type": event_type,
        "stream": {
            "running": stream_state["running"],
            "dataset": stream_state["dataset"],
            "target_tps": stream_state["target_tps"],
            "max_rows": stream_state["max_rows"],
            "streamed_rows": stream_state["streamed_rows"],
            "fx_usd_bdt": stream_state["fx_usd_bdt"],
            "fx_source": stream_state["fx_source"],
        },
        "metrics": ledger.get_metrics(current_tps=stream_state["current_tps"]),
        "recent_txs": list(ledger.recent_txs)[:25],
        "recent_blocks": ledger.get_blocks(limit=10),
        "tps_history": list(ledger.tps_history)[-40:],
    }
    if extra:
        payload["extra"] = extra

    text = json.dumps(payload)
    dead = []
    for ws in list(ws_clients):
        try:
            await ws.send_text(text)
        except Exception:
            dead.append(ws)
    for ws in dead:
        ws_clients.discard(ws)


async def _run_dataset_stream(dataset_name: Optional[str], target_tps: int, max_rows: int) -> None:
    csv_path = resolve_dataset_path(dataset_name)
    stream_state["running"] = True
    stream_state["dataset"] = csv_path.name
    stream_state["target_tps"] = target_tps
    stream_state["max_rows"] = max_rows
    stream_state["streamed_rows"] = 0

    window_start = time.perf_counter()
    window_count = 0
    chunk_size = max(1, min(50, target_tps // 10))
    target_chunk_interval = chunk_size / float(target_tps)

    try:
        chunk_start = time.perf_counter()
        for record in stream_paysim_records(csv_path, max_rows=max_rows):
            if not stream_state["running"]:
                break

            ledger.process_transaction(record, auto_commit_block=True)
            stream_state["streamed_rows"] += 1
            window_count += 1

            if window_count >= chunk_size:
                now = time.perf_counter()
                elapsed_window = now - window_start
                if elapsed_window >= 0.25:
                    inst_tps = window_count / elapsed_window
                    stream_state["current_tps"] = round(inst_tps, 2)
                    metrics = ledger.get_metrics(current_tps=inst_tps)
                    ledger.tps_history.append(
                        {
                            "t": time.strftime("%H:%M:%S"),
                            "tps": round(inst_tps, 1),
                            "crypto_ms": metrics["avg_crypto_latency_ms"],
                            "e2e_ms": metrics["avg_e2e_latency_ms"],
                        }
                    )
                    await broadcast_snapshot("tick")
                    window_start = now
                    window_count = 0

                # Pace stream rate to target_tps without hogging event loop
                elapsed_chunk = now - chunk_start
                sleep_for = target_chunk_interval - elapsed_chunk
                if sleep_for > 0:
                    await asyncio.sleep(sleep_for)
                else:
                    await asyncio.sleep(0)
                chunk_start = time.perf_counter()

        # Seal remaining pending endorsed transactions at stream completion
        ledger.commit_pending_block()
        await broadcast_snapshot("completed")
    except Exception as exc:
        await broadcast_snapshot("error", {"message": str(exc)})
    finally:
        stream_state["running"] = False
        stream_state["current_tps"] = 0.0
        await broadcast_snapshot("stopped")


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_sample_dataset()
    rate, src = fetch_live_usd_bdt_rate()
    stream_state["fx_usd_bdt"] = rate
    stream_state["fx_source"] = src
    yield
    stream_state["running"] = False
    task = stream_state.get("task")
    if task and not task.done():
        task.cancel()


app = FastAPI(title="GovLedger-MFS Real-Time Supervisory Node", version="1.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard() -> HTMLResponse:
    index_path = STATIC_DIR / "index.html"
    return HTMLResponse(index_path.read_text(encoding="utf-8"))


@app.get("/api/datasets")
async def api_datasets() -> Dict[str, Any]:
    return {"datasets": list_available_datasets()}


@app.get("/api/status")
async def api_status() -> Dict[str, Any]:
    return {
        "stream": {
            "running": stream_state["running"],
            "dataset": stream_state["dataset"],
            "target_tps": stream_state["target_tps"],
            "max_rows": stream_state["max_rows"],
            "streamed_rows": stream_state["streamed_rows"],
            "fx_usd_bdt": stream_state["fx_usd_bdt"],
            "fx_source": stream_state["fx_source"],
        },
        "metrics": ledger.get_metrics(current_tps=stream_state["current_tps"]),
    }


@app.post("/api/stream/start")
async def api_stream_start(req: StreamStartRequest) -> Dict[str, Any]:
    if stream_state["running"]:
        raise HTTPException(status_code=409, detail="Real-time stream is already running.")

    if req.reset_before_start:
        ledger.reset()
    ledger.batch_size = req.batch_size

    task = asyncio.create_task(_run_dataset_stream(req.dataset, req.target_tps, req.max_rows))
    stream_state["task"] = task
    return {"started": True, "dataset": resolve_dataset_path(req.dataset).name, "target_tps": req.target_tps}


@app.post("/api/stream/stop")
async def api_stream_stop() -> Dict[str, Any]:
    stream_state["running"] = False
    task = stream_state.get("task")
    if task and not task.done():
        await asyncio.sleep(0.05)
    ledger.commit_pending_block()
    await broadcast_snapshot("stopped")
    return {"stopped": True, "total_processed": ledger.total_processed}


@app.post("/api/reset")
async def api_reset() -> Dict[str, Any]:
    stream_state["running"] = False
    await asyncio.sleep(0.05)
    ledger.reset()
    stream_state["streamed_rows"] = 0
    stream_state["current_tps"] = 0.0
    await broadcast_snapshot("reset")
    return {"reset": True}


@app.post("/api/tx/submit")
async def api_submit_tx(req: ManualTxRequest) -> Dict[str, Any]:
    event = {
        "step": 1,
        "tx_type": req.tx_type.upper(),
        "amount": req.amount,
        "sender": req.sender.strip(),
        "receiver": req.receiver.strip(),
        "operator": req.operator.strip(),
        "channel": req.channel.strip(),
    }
    res = ledger.process_transaction(event, auto_commit_block=False)
    sealed = ledger.commit_pending_block()
    # Fetch updated receipt state if committed
    tx_id = res["transaction"]["tx_id"]
    receipt = ledger.verify_receipt(tx_id) if sealed else {"verified": False}
    await broadcast_snapshot("manual_tx")
    return {
        "transaction": ledger.get_transactions(limit=1)[0],
        "sealed_block": sealed,
        "merkle_receipt": receipt,
    }


@app.get("/api/blocks")
async def api_blocks(limit: int = 25) -> Dict[str, Any]:
    return {"blocks": ledger.get_blocks(limit=limit)}


@app.get("/api/transactions")
async def api_transactions(status: str = "ALL", limit: int = 60) -> Dict[str, Any]:
    return {"transactions": ledger.get_transactions(status_filter=status, limit=limit)}


@app.get("/api/receipt/{tx_id}")
async def api_receipt(tx_id: str) -> Dict[str, Any]:
    res = ledger.verify_receipt(tx_id)
    if not res.get("found"):
        raise HTTPException(status_code=404, detail=res.get("error", "Not found"))
    return res


@app.post("/api/verify-merkle")
async def api_verify_merkle(req: VerifyMerkleRequest) -> Dict[str, Any]:
    res = ledger.verify_receipt(req.tx_id, tampered_amount=req.tampered_amount)
    if not res.get("found"):
        raise HTTPException(status_code=404, detail=res.get("error", "Not found"))
    return res


@app.post("/api/upload-dataset")
async def api_upload_dataset(file: UploadFile = File(...)) -> Dict[str, Any]:
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only PaySim-format .csv files are accepted.")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = Path(file.filename).name
    dest = DATA_DIR / safe_name
    content = await file.read()
    dest.write_bytes(content)

    # Validate PaySim header compatibility quickly
    try:
        next(stream_paysim_records(dest, max_rows=1), None)
    except Exception as exc:
        dest.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=f"Invalid PaySim CSV: {exc}")

    return {"uploaded": safe_name, "size_kb": round(len(content) / 1024.0, 1)}


@app.post("/api/benchmark")
async def api_run_benchmark(req: BenchmarkRequest) -> Dict[str, Any]:
    """Run batch benchmark (N = 100, 500, 1000, 2500) directly on real PaySim dataset rows."""
    if stream_state["running"]:
        raise HTTPException(status_code=409, detail="Stop the live stream before running batch benchmark.")

    csv_path = resolve_dataset_path(req.dataset)
    results = []

    for n in req.batch_sizes:
        bench_db = DATA_DIR / "_bench_tmp.db"
        if bench_db.exists():
            bench_db.unlink()
        b_ledger = GovLedgerConsortium(db_path=bench_db, batch_size=n)
        try:
            records = list(stream_paysim_records(csv_path, max_rows=n))
            crypto_times = []
            t_batch_start = time.perf_counter()
            for rec in records:
                res = b_ledger.process_transaction(rec, auto_commit_block=False)
                crypto_times.append(res["transaction"]["crypto_ms"])
            block = b_ledger.commit_pending_block()
            total_s = time.perf_counter() - t_batch_start

            crypto_sorted = sorted(crypto_times)
            avg_ms = round(sum(crypto_sorted) / len(crypto_sorted), 4) if crypto_sorted else 0.0
            p95_idx = min(len(crypto_sorted) - 1, int(math.ceil(0.95 * len(crypto_sorted))) - 1) if crypto_sorted else 0
            p95_ms = round(crypto_sorted[p95_idx], 4) if crypto_sorted else 0.0
            seal_ms = round(block["seal_time_ms"], 4) if block else 0.0
            tps = round(len(records) / total_s, 2) if total_s > 0 else 0.0

            results.append(
                {
                    "batch_size": n,
                    "dataset": csv_path.name,
                    "committed": b_ledger.total_committed,
                    "rejected_aml_or_balance": b_ledger.total_rejected,
                    "avg_tx_crypto_ms": avg_ms,
                    "p95_crypto_ms": p95_ms,
                    "merkle_bb_seal_ms": seal_ms,
                    "total_batch_time_s": round(total_s, 4),
                    "throughput_tps": tps,
                }
            )
        finally:
            b_ledger.close()
            if bench_db.exists():
                bench_db.unlink()
            for ext in ("-wal", "-shm"):
                p = Path(str(bench_db) + ext)
                if p.exists():
                    p.unlink()

    return {"dataset": csv_path.name, "results": results}


@app.websocket("/ws/live")
async def websocket_live(ws: WebSocket) -> None:
    await ws.accept()
    ws_clients.add(ws)
    try:
        await ws.send_text(
            json.dumps(
                {
                    "type": "init",
                    "stream": {
                        "running": stream_state["running"],
                        "dataset": stream_state["dataset"],
                        "target_tps": stream_state["target_tps"],
                        "max_rows": stream_state["max_rows"],
                        "streamed_rows": stream_state["streamed_rows"],
                        "fx_usd_bdt": stream_state["fx_usd_bdt"],
                        "fx_source": stream_state["fx_source"],
                    },
                    "metrics": ledger.get_metrics(current_tps=stream_state["current_tps"]),
                    "recent_txs": list(ledger.recent_txs)[:25],
                    "recent_blocks": ledger.get_blocks(limit=10),
                    "tps_history": list(ledger.tps_history)[-40:],
                }
            )
        )
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_clients.discard(ws)
    except Exception:
        ws_clients.discard(ws)
