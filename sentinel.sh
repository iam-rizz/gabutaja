#!/bin/bash

HDS_DIR="/tmp/hddsentinel"
HDS_BIN="$HDS_DIR/HDSentinel"
RAW="/tmp/hds_raw.txt"

# Status limits: health in percent, temperature in Celsius
HEALTH_WARN=80
HEALTH_CRIT=50
TEMP_WARN=50
TEMP_CRIT=60

if [ ! -x "$HDS_BIN" ]; then
    echo "Downloading HDSentinel..." >&2
    mkdir -p "$HDS_DIR"
    cd "$HDS_DIR" || exit 1
    if ! wget -q https://www.hdsentinel.com/hdslin/hdsentinel-020c-x64.zip ||
       ! unzip -qo hdsentinel-020c-x64.zip; then
        echo "ERROR: could not download HDSentinel." >&2
        exit 1
    fi
    chmod +x HDSentinel
fi

cd "$HDS_DIR" || exit 1

if [ "$EUID" -ne 0 ]; then
    echo "WARNING: not running as root — HDSentinel may not detect any drives." >&2
fi

# Colours and terminal width only apply when printing to a terminal
color=0
cols=200
if [ -t 1 ]; then
    cols=$(tput cols)
    [ -z "$NO_COLOR" ] && color=1
fi

# Scan in the background so a spinner can run meanwhile
./HDSentinel > "$RAW" &
pid=$!
if [ -t 1 ]; then
    frames=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
    i=0
    while kill -0 "$pid" 2>/dev/null; do
        printf '\r%s Scanning drives...' "${frames[i++ % 10]}"
        sleep 0.1
    done
    printf '\r\033[K'
fi
wait "$pid"

awk -v color="$color" -v cols="$cols" -v raw="$RAW" \
    -v host="$HOSTNAME" -v now="$(date '+%Y-%m-%d %H:%M')" \
    -v hwarn="$HEALTH_WARN" -v hcrit="$HEALTH_CRIT" \
    -v twarn="$TEMP_WARN" -v tcrit="$TEMP_CRIT" '
function trim(s) {
  sub(/^[ \t]+/, "", s)
  sub(/[ \t\r]+$/, "", s)
  return s
}

function rep(s, times,   out) {
  while (times-- > 0) out = out s
  return out
}

function paint(s, code) { return code s off }

# HDSentinel reports MiB, drives are sold in decimal GB/TB
function human(mib,   gb) {
  gb = mib * 1048576 / 1000000000
  if (gb >= 1000) return sprintf("%.2f TB", gb / 1000)
  return sprintf("%.0f GB", gb)
}

# Levels: 0 = OK, 1 = warning, 2 = critical
function health_level(h) {
  if (h < hcrit) return 2
  if (h < hwarn) return 1
  return 0
}

function temp_level(t) {
  if (t == "") return 0
  if (t >= tcrit) return 2
  if (t >= twarn) return 1
  return 0
}

# Store one table cell. Pass width for text with non-ASCII characters,
# because some awk versions count bytes instead of characters.
function put(r, c, s, code, width) {
  if (s == "") s = "-"
  if (width == "") width = length(s)
  txt[r, c] = s
  clr[r, c] = code
  len[r, c] = width
  if (width > w[c]) w[c] = width
}

# Add the drive that was just read to the table
function save(   hl, tl) {
  if (dev == "") return
  if (sn == "" || health !~ /^[0-9]/ || perf !~ /^[0-9]/) {
    if (skipped != "") skipped = skipped ", "
    skipped = skipped dev " (" model ")"
    return
  }
  n++
  pct[n] = health + 0
  hl = health_level(pct[n])
  tl = temp_level(temp)
  lv[n] = (hl > tl) ? hl : tl
  count[lv[n]]++
  total_mib += size

  put(n, 1, dev, cyan)
  put(n, 2, model)
  put(n, 3, sn)
  put(n, 4, human(size))
  if (temp == "") put(n, 5, "-")
  else put(n, 5, temp "°C", lvl[tl], length(temp) + 2)
  put(n, 6, pot)
  put(n, 7, tbw)
  put(n, 8, life)
  put(n, 10, (perf + 0) "%")
}

function row(r, sym,   c, gap, line) {
  line = sym " "
  for (c = 1; c <= nc; c++) {
    if (c > 1) line = line "  "
    gap = rep(" ", w[c] - len[r, c])
    if (substr(align, c, 1) == "R") line = line gap paint(txt[r, c], clr[r, c])
    else line = line paint(txt[r, c], clr[r, c]) gap
  }
  print line
}

function tally(l, label) {
  return paint(mark[l] " " count[l] " " label, count[l] ? lvl[l] : dim)
}

BEGIN {
  if (color == 1) {
    red   = "\033[31m"; green = "\033[32m"; yellow = "\033[33m"
    cyan  = "\033[36m"; bold  = "\033[1m";  dim    = "\033[2m"
    badge = "\033[30;46m"; off = "\033[0m"
  }
  lvl[0] = green; lvl[1] = yellow; lvl[2] = red
  mark[0] = "●";  mark[1] = "▲";   mark[2] = "✖"
  count[0] = count[1] = count[2] = 0

  nc = split("Device,Model,S/N,Size,Temp,PoT,TBW,EstLife,Health,Perf", head, ",")
  align = "LLLRRRRRLR"
  for (c = 1; c <= nc; c++) put(0, c, head[c], bold)
}

# Split "label : value" at the first colon
{
  p = index($0, ":")
  if (p == 0) next
  key = trim(substr($0, 1, p - 1))
  val = trim(substr($0, p + 1))
}

key ~ /^HDD Device/ {
  save()
  dev = val
  model = sn = size = temp = pot = life = tbw = health = perf = ""
}

key == "HDD Model ID"  { model  = val }
key == "HDD Serial No" { sn     = val }
key == "HDD Size"      { size   = val }
key == "Temperature"   { if (val ~ /^[0-9]/) temp = val + 0 }
key == "Power on time" { sub(/ days?, /, "d ", val); sub(/ hours?$/, "h", val); pot = val }
key == "Est. lifetime" { sub(/^more than /, ">", val); sub(/ days?$/, "d", val); life = val }
key == "Total written" { tbw    = val }
key == "Health"        { health = val }
key == "Performance"   { perf   = val }

END {
  save()
  print ""
  print paint(" DRIVE AUDIT ", badge) "  " host "  " paint(now, dim)
  print ""

  if (n == 0)
    print paint("No drives with readable health data.", yellow)
  else {
    # The health bar uses the room left in the terminal, up to 10 characters
    total = 2 * nc
    for (c = 1; c <= nc; c++) total += w[c]
    b = cols - total + 1
    if (b > 10) b = 10
    if (b < 5) b = 0
    if (b) total += b - 1

    for (r = 1; r <= n; r++) {
      code = lvl[health_level(pct[r])]
      if (b) {
        full = int((pct[r] * b + 50) / 100)
        bar = paint(rep("█", full), code) paint(rep("░", b - full), dim)
        put(r, 9, bar " " paint(sprintf("%4s", pct[r] "%"), code), "", b + 5)
      } else
        put(r, 9, pct[r] "%", code)
    }

    rule = paint(rep("─", total), dim)
    row(0, " ")
    print rule
    for (r = 1; r <= n; r++) row(r, paint(mark[lv[r]], lvl[lv[r]]))
    print rule
    print tally(0, "OK") "   " tally(1, "warning") "   " tally(2, "critical") "   Drives: " n "   Capacity: " human(total_mib)
  }

  if (skipped != "")
    print paint("Skipped (no S/N or health data): " skipped, yellow)
  print paint("Raw output: " raw, dim)
}' "$RAW"
