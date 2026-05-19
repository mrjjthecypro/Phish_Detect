@echo off
TITLE PhishDetect CLI

if not "%~1"=="" (
    python phishdetect.py %*
    echo.
    pause
    exit /b
)

:loop
cls
python -c "from colorama import init, Fore, Style; init(autoreset=True); print(Fore.CYAN + '=============================================================='); print(Style.BRIGHT + Fore.GREEN + '                       PhishDetect'); print(Fore.YELLOW + '    Author: Mr.Jabasan Junaid- The Security Practitioner'); print(Fore.CYAN + '=============================================================='); print(Style.BRIGHT + Fore.WHITE + 'Welcome to PhishDetect! (Press Ctrl+C to exit at any time)'); print(Fore.CYAN + '==============================================================')"
echo To analyze a URL, simply type or paste it below.
set /p target="Target URL (or press Enter to see Help): "

if "%target%"=="" (
    python phishdetect.py
) else (
    python phishdetect.py --url "%target%"
)

echo.
echo Analysis complete. Press any key to run another scan...
pause >nul
goto loop
