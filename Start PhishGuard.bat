@echo off
title PhishGuard Launcher

echo =====================================
echo          PHISHGUARD
echo =====================================
echo.

echo Starting Backend...
start "PhishGuard Backend" cmd /k "cd /d C:\Users\Ananya Varshney\OneDrive\Desktop\Projects\Phishing URL Detector\backend && .venv\Scripts\activate && python -m uvicorn app.main:app --reload"

timeout /t 3 /nobreak >nul

echo Starting Frontend...
start "PhishGuard Frontend" cmd /k "cd /d C:\Users\Ananya Varshney\OneDrive\Desktop\Projects\Phishing URL Detector\frontend && npm run dev"

timeout /t 3 /nobreak >nul

echo.
echo PhishGuard is starting!
echo Frontend: http://localhost:5173
echo Backend:  http://127.0.0.1:8000
echo.

start http://localhost:5173

exit