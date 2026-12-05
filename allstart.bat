@echo off
setlocal enabledelayedexpansion

cd /d "%~dp0"
echo ============================================================
echo  SentriOps - Starting All Servers
echo ============================================================

REM 1. Ensure environment files exist
if not exist ".env" (
    if exist ".env.example" (
        echo [setup] Copying .env.example to .env
        copy /Y ".env.example" ".env" >nul
    ) else (
        echo [error] Missing .env and .env.example
        exit /b 1
    )
)

if not exist "frontend\.env" (
    if exist "frontend\.env.example" (
        echo [setup] Copying frontend\.env.example to frontend\.env
        copy /Y "frontend\.env.example" "frontend\.env" >nul
    )
)

REM 2. Check Docker availability and start Docker Desktop if needed
docker info >nul 2>&1
if errorlevel 1 (
    echo [docker] Docker daemon not running. Attempting to start Docker Desktop...
    if exist "%LOCALAPPDATA%\Programs\DockerDesktop\Docker Desktop.exe" (
        start "" "%LOCALAPPDATA%\Programs\DockerDesktop\Docker Desktop.exe"
    ) else if exist "%ProgramFiles%\Docker\Docker\Docker Desktop.exe" (
        start "" "%ProgramFiles%\Docker\Docker\Docker Desktop.exe"
    )
    set /a WAIT_COUNT=0
    :wait_docker
    docker info >nul 2>&1
    if not errorlevel 1 goto docker_ready
    set /a WAIT_COUNT+=1
    if !WAIT_COUNT! GEQ 30 (
        echo [error] Docker Desktop did not become ready within 60 seconds.
        echo         Start Docker Desktop manually and re-run allstart.bat.
        exit /b 1
    )
    ping -n 3 127.0.0.1 >nul
    goto wait_docker
)

:docker_ready
echo [docker] Docker engine is ready.

REM 3. Start PostgreSQL + FastAPI backend via Docker Compose
docker compose version >nul 2>&1
if not errorlevel 1 (
    echo [backend] Running: docker compose up -d
    docker compose up -d
) else (
    echo [backend] Running: docker-compose up -d
    docker-compose up -d
)
if errorlevel 1 (
    echo [error] Failed to start backend containers.
    exit /b 1
)

REM 4. Wait for FastAPI health endpoint
echo [backend] Waiting for FastAPI at http://127.0.0.1:8000/health ...
powershell -NoProfile -Command "$ok=$false; for($i=0;$i -lt 20;$i++){ try { $r=Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8000/health' -TimeoutSec 2; if($r.StatusCode -eq 200 -or $r.StatusCode -eq 503){ $ok=$true; break } } catch { if($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 503){ $ok=$true; break } }; Start-Sleep -Seconds 2 }; if($ok){ exit 0 } else { exit 1 }"
if errorlevel 1 (
    echo [warn] Backend health check did not return 200/503 within 40s; continuing startup.
) else (
    echo [backend] FastAPI backend is responding on http://127.0.0.1:8000
)

:start_frontend
REM 5. Ensure Node/npm and frontend dependencies are ready
where npm >nul 2>&1
if errorlevel 1 (
    echo [error] npm was not found on PATH. Install Node.js 20+ to run the dashboard.
    exit /b 1
)

if not exist "frontend\node_modules" (
    echo [frontend] Installing npm dependencies...
    pushd frontend
    call npm install
    if errorlevel 1 (
        popd
        echo [error] npm install failed.
        exit /b 1
    )
    popd
)

REM 6. Launch Vite dev server in a dedicated terminal window if port 5173 is free
powershell -NoProfile -Command "try { $c = New-Object System.Net.Sockets.TcpClient('127.0.0.1', 5173); $c.Close(); exit 0 } catch { exit 1 }" >nul 2>&1
if not errorlevel 1 (
    echo [frontend] Dashboard server is already running at http://127.0.0.1:5173/
) else (
    echo [frontend] Launching Vite dashboard at http://127.0.0.1:5173/ ...
    start "SentriOps Frontend" cmd /k "cd /d "%~dp0frontend" && npm run dev -- --host 127.0.0.1 --port 5173"
)

echo.
echo ============================================================
echo  All SentriOps services started:
echo    - Dashboard UI : http://127.0.0.1:5173/
echo    - Backend API  : http://localhost:8000/
echo    - API Docs     : http://localhost:8000/docs
echo    - Health Check : http://localhost:8000/health
echo    - PostgreSQL   : localhost:5433
echo ============================================================
endlocal
exit /b 0
