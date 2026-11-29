#!/bin/bash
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
  --extra ~/Desktop/datasets/xroots/h1_xroots/devto \
  --extra ~/Desktop/datasets/xroots/h1_xroots/web3c4 \
  --extra ~/Desktop/datasets/xroots/h1_xroots/mobilesec \
  > build_x4.log 2>&1 &
echo BUILD_X4_LAUNCHED
