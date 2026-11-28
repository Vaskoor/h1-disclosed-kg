#!/bin/bash
cd ~/h1scrape_run || exit 1
for y in 2012 2013 2014 2015 2016 2017 2018 2019 2020 2021 2022 2023 2024 2025 2026 2027; do
  python3 scrape_index2.py --qs "disclosed:true AND disclosed_at:[$y-01-01 TO $((y+1))-01-01]" --partition "y$y" --size 100 --pages 120 --delay 0.25 >> harvest3_log.txt 2>&1
done
echo YEARS_DONE >> harvest3_log.txt
