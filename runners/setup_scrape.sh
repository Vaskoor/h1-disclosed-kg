#!/bin/bash
cd ~/h1scrape_run || exit 1
python3 -c "import playwright" 2>/dev/null || pip3 install --quiet playwright
python3 -c "from playwright.sync_api import sync_playwright" || { echo PLAYWRIGHT_FAIL; exit 1; }
ls /Applications | grep -qi "Google Chrome" || python3 -m playwright install chromium
python3 scrape_index.py --pages 3 --tag smoke
echo SETUP_DONE
