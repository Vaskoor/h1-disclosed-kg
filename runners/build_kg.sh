#!/bin/bash
cd ~/Desktop/datasets/xroots/h1_xroots || exit 1
for d in h1deep2 h1stub; do
  for f in $d/reports/*/meta.json; do
    id=$(python3 -c "import json;print(json.load(open('$f'))['id'])" 2>/dev/null)
    if [ -n "$id" ] && [ -d "h1deep/reports/$id" ]; then rm -rf "$d/reports/$id"; fi
  done
done
echo "after dedupe: h1deep2=$(ls h1deep2/reports | wc -l) h1stub=$(ls h1stub/reports | wc -l) h1deep=$(ls h1deep/reports | wc -l) devto=$(ls devto/reports | wc -l)"
cd ~/Desktop/datasets
nohup python3 ~/Documents/CanvaHunt/h1_build_kg2.py --root ~/Desktop/datasets \
  --out ~/Desktop/datasets/h1_kg \
  --extra ~/Desktop/datasets/writeups_marco \
  --extra ~/Desktop/datasets/writeups_pl \
  --extra ~/Desktop/datasets/xroots/h1_xroots/h1mon \
  --extra ~/Desktop/datasets/xroots/h1_xroots/h1arch \
  --extra ~/Desktop/datasets/xroots/h1_xroots/bugcrowd \
  --extra ~/Desktop/datasets/xroots/h1_xroots/infosecwriteups \
  --extra ~/Desktop/datasets/xroots/h1_xroots/systemweakness \
  --extra ~/Desktop/datasets/xroots/h1_xroots/intigriti \
  --extra ~/Desktop/datasets/xroots/h1_xroots/awesome2 \
  --extra ~/Desktop/datasets/xroots/h1_xroots/h1deep \
  --extra ~/Desktop/datasets/xroots/h1_xroots/h1deep2 \
  --extra ~/Desktop/datasets/xroots/h1_xroots/h1stub \
  --extra ~/Desktop/datasets/xroots/h1_xroots/devto \
  > build_x3.log 2>&1 &
echo BUILD_LAUNCHED
