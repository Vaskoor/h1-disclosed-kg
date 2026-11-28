#!/bin/bash
cd ~/h1scrape_run || exit 1
for s in critical high medium low none; do
  python3 scrape_index2.py --probe --partition $s >> partition_totals.txt 2>&1
done
for s in critical high medium low none; do
  python3 scrape_index2.py --partition $s --pages 400 --delay 0.3 >> harvest_log.txt 2>&1
done
python3 scrape_index2.py --partition all --pages 400 --delay 0.3 >> harvest_log.txt 2>&1
echo ALL_HARVEST_DONE >> harvest_log.txt
