#!/bin/bash

# If arguments are provided, run them and exit
if [ $# -gt 0 ]; then
    python3 phishdetect.py "$@"
    echo ""
    read -n 1 -s -r -p "Press any key to continue..."
    echo ""
    exit 0
fi

# Interactive loop if no arguments are provided
while true; do
    clear
    echo -e "\e[36m==============================================================\e[0m"
    echo -e "\e[1;32m                       PhishDetect\e[0m"
    echo -e "\e[33m    Author: Mr.Jabasan Junaid- The Security Practitioner\e[0m"
    echo -e "\e[36m==============================================================\e[0m"
    echo -e "\e[1;37mWelcome to PhishDetect! (Press Ctrl+C to exit at any time)\e[0m"
    echo -e "\e[36m==============================================================\e[0m"
    echo "To analyze a URL, simply type or paste it below."
    read -p "Target URL (or press Enter to see Help): " target

    if [ -z "$target" ]; then
        python3 phishdetect.py
    else
        python3 phishdetect.py --url "$target"
    fi

    echo ""
    read -n 1 -s -r -p "Analysis complete. Press any key to run another scan..."
    echo ""
done
