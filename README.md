# GovLedger-MFS (Real-Time Dataset Consortium Prototype)

Real-time consortium blockchain prototype for Bangladesh Mobile Financial Services (**bKash**, **Rocket**, **Nagad**, **Commercial Banks**, and **Bangladesh Bank Supervisory Validator**), refactored out of static synthetic simulation into a live PaySim-schema dataset streamer with Execute-Order-Validate consensus, NIST P-256 ECDSA signatures, SHA-256 Merkle proofs, and an executive supervisory web dashboard.

## Project Structure (`D:\Project\MFS`)
- `app/crypto_engine.py`: NIST P-256 ECDSA key generation/signing, SHA-256 hashing, binary Merkle tree, and `verify_merkle_proof()`.
- `app/dataset_adapter.py`: PaySim-schema CSV streamer (`PS_*.csv`) + automatic Bangladesh-calibrated 10,000-row sample generator (`data/bd_mfs_paysim_sample.csv`) + live USD/BDT reference rate lookup.
- `app/consortium_ledger.py`: Thread-safe SQLite (WAL) World State, daily limit ($L_{\max} = 50,000$ BDT) & solvency smart contract enforcement, multi-peer endorsement policy, and Bangladesh Bank block sealing (`Sig_BB`).
- `app/server.py`: FastAPI REST + `/ws/live` WebSocket streaming server.
- `static/index.html`: Real-time Supervisory Dashboard, USSD/App transaction tester, block explorer, and Merkle Receipt tampering demo.
- `run_benchmark.py`: CLI benchmark runner (`N = 100, 500, 1000, 2500`) exporting CSV metrics for Chapter 4.
- `tests/test_govledger.py`: Automated cryptographic, smart-contract, dataset, and API tests.

## How to Run

### 1. Start the Live Real-Time Supervisory Dashboard
```powershell
cd D:\Project\MFS
C:\Users\jahangir\AppData\Local\Python\bin\python.exe -m uvicorn app.server:app --host 127.0.0.1 --port 8050
```
Then open `http://127.0.0.1:8050` in your browser and click **Start Real-Time Stream** (or **Run N=100..2500 Benchmark**).

### 2. Using the Full Kaggle PaySim CSV
Place `PS_20174392719_1491204439457_log.csv` inside `D:\Project\MFS\data\` (or upload a CSV slice directly in the dashboard's **Upload Kaggle PaySim CSV** control) and select it in the dataset dropdown.

### 3. Run Automated Benchmark (CLI) & Tests
```powershell
cd D:\Project\MFS
C:\Users\jahangir\AppData\Local\Python\bin\python.exe -m unittest discover -s tests -v
C:\Users\jahangir\AppData\Local\Python\bin\python.exe run_benchmark.py
```
