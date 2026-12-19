@echo off
cd /d D:\Project\MFS
echo Starting GovLedger-MFS Real-Time Supervisory Node at http://127.0.0.1:8050
C:\Users\jahangir\AppData\Local\Python\bin\python.exe -m uvicorn app.server:app --host 127.0.0.1 --port 8050
pause
