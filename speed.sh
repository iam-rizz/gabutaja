#!/usr/bin/env bash
# speed.sh - tes kecepatan internet via Cloudflare
#   wget -qO- https://raw.githubusercontent.com/iam-rizz/gabutaja/main/speed.sh | bash
#   wget -qO- https://raw.githubusercontent.com/iam-rizz/gabutaja/speed.sh | bash -s -- -6 -n 8

set -u
export LC_ALL=C

HOST="https://speed.cloudflare.com"
IPV=4
STREAMS=4
MAXTIME=15
DOWN_BYTES=25000000   # per koneksi
UP_BYTES=10000000     # per koneksi
SPIN_PID=""

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  B=$'\033[1m'; D=$'\033[2m'; R=$'\033[0m'
  RED=$'\033[31m'; GRN=$'\033[32m'; YLW=$'\033[33m'; MAG=$'\033[35m'; CYN=$'\033[36m'
else
  B=''; D=''; R=''; RED=''; GRN=''; YLW=''; MAG=''; CYN=''
fi

usage() {
  cat <<'EOF'
Pakai: speed.sh [opsi]
  -4         pakai IPv4 (default)
  -6         pakai IPv6
  -n ANGKA   jumlah koneksi paralel, 1-16 (default 4)
  -t DETIK   batas waktu tiap tes (default 15)
  -h         tampilkan bantuan
EOF
}

die() { printf '%sError:%s %s\n' "$RED" "$R" "$1" >&2; exit 1; }

spin_start() {
  [ -t 2 ] || return 0
  printf '\033[?25l' >&2
  (
    while kill -0 $$ 2>/dev/null; do
      for f in '⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏'; do
        printf '\r  %s%s%s %s' "$CYN" "$f" "$R" "$1" >&2
        sleep 0.1
      done
    done
  ) &
  SPIN_PID=$!
}

spin_stop() {
  [ -n "$SPIN_PID" ] || return 0
  kill "$SPIN_PID" 2>/dev/null
  wait "$SPIN_PID" 2>/dev/null
  SPIN_PID=""
  printf '\r\033[K\033[?25h' >&2
}

# Output per koneksi: http_code bytes waktu_mulai waktu_selesai
run_streams() {
  local i pids=""
  trap 'kill $pids 2>/dev/null; exit 130' INT TERM
  for ((i = 0; i < STREAMS; i++)); do
    if [ "$1" = down ]; then
      "${CURL[@]}" -m "$MAXTIME" -o /dev/null \
        -w '%{http_code} %{size_download} %{time_pretransfer} %{time_total}\n' \
        "$HOST/__down?bytes=$DOWN_BYTES" &
    else
      head -c "$UP_BYTES" /dev/zero | "${CURL[@]}" -m "$MAXTIME" -o /dev/null \
        -H 'Expect:' -H 'Content-Type: application/octet-stream' \
        -w '%{http_code} %{size_upload} %{time_pretransfer} %{time_total}\n' \
        --data-binary @- "$HOST/__up" &
    fi
    pids="$pids $!"
  done
  wait
}

# Total data semua koneksi dibagi durasi transfer
mbps() {
  awk '
    $1 < 400 && $2 > 0 && $4 > $3 {
      bytes += $2
      if (!n++ || $3 + 0 < t0) t0 = $3 + 0
      if ($4 + 0 > t1) t1 = $4 + 0
    }
    END { if (n) printf "%.2f", bytes * 8 / (t1 - t0) / 1e6; else printf "0" }'
}

# Ping = rata-rata waktu TCP connect, jitter = rata-rata selisih antar ping
latency() {
  local i
  for i in 1 2 3 4 5 6; do
    "${CURL[@]}" -m 5 -o /dev/null -w '%{time_namelookup} %{time_connect}\n' "$HOST/cdn-cgi/trace"
  done | awk '
    $2 > $1 {
      ms = ($2 - $1) * 1000; sum += ms
      if (n++) { d = ms - prev; jit += (d < 0 ? -d : d) }
      prev = ms
    }
    END { if (n) printf "%.1f %.1f", sum / n, (n > 1 ? jit / (n - 1) : 0); else printf "- -" }'
}

# Skala logaritmik, penuh di 1000 Mbit/s
bar() {
  awk -v v="$1" 'BEGIN {
    n = (v > 1) ? int(log(v) / log(1000) * 24 + 0.5) : 0
    for (i = 1; i <= 24; i++) printf "%s", (i <= n ? "█" : "░")
  }'
}

info() { printf '  %s%-9s%s %s\n' "$D" "$1" "$R" "${2:--}"; }

result() {
  if [ "$2" = 0 ]; then
    printf '  %s%-9s%s %sgagal%s\n' "$B" "$1" "$R" "$RED" "$R"
  else
    printf '  %s%-9s%s %s%8.2f%s Mbit/s  %s%s%s\n' \
      "$B" "$1" "$R" "$B$3" "$2" "$R" "$3" "$(bar "$2")" "$R"
  fi
}

field() { printf '%s\n' "$trace" | awk -F= -v k="$1" '$1 == k { print $2 }'; }

main() {
  local opt trace isp ping jitter down up

  while getopts '46n:t:h' opt; do
    case $opt in
      4) IPV=4 ;;
      6) IPV=6 ;;
      n) STREAMS=$OPTARG ;;
      t) MAXTIME=$OPTARG ;;
      h) usage; exit 0 ;;
      *) usage >&2; exit 2 ;;
    esac
  done
  case $STREAMS in [1-9]|1[0-6]) ;; *) die "-n harus angka 1-16" ;; esac
  case $MAXTIME in ''|0*|*[!0-9]*) die "-t harus angka lebih dari 0" ;; esac
  command -v curl >/dev/null 2>&1 || die "curl belum terpasang (contoh: apt install curl)"

  CURL=(curl "-$IPV" -s --connect-timeout 5)
  trap spin_stop EXIT
  trap 'exit 130' INT TERM

  printf '\n  %s⚡ SPEEDTEST%s %sCloudflare, IPv%s, %s koneksi%s\n\n' \
    "$B$CYN" "$R" "$D" "$IPV" "$STREAMS" "$R"

  spin_start "Menghubungi server..."
  trace=$("${CURL[@]}" -m 8 "$HOST/cdn-cgi/trace") || { spin_stop; die "tidak bisa terhubung lewat IPv$IPV"; }
  isp=$("${CURL[@]}" -f -m 5 https://ipinfo.io/org) || isp=""
  spin_stop
  info "IP" "$(field ip)"
  info "ISP" "$isp"
  info "Server" "$(field colo) (lokasi Anda: $(field loc))"

  spin_start "Tes ping..."
  read -r ping jitter <<<"$(latency)"
  spin_stop
  printf '\n  %s%-9s%s %s%8s%s ms      %sjitter %s ms%s\n' \
    "$B" "Ping" "$R" "$B$YLW" "$ping" "$R" "$D" "$jitter" "$R"

  spin_start "Tes download..."
  down=$(run_streams down | mbps)
  spin_stop
  result "Download" "$down" "$GRN"

  spin_start "Tes upload..."
  up=$(run_streams up | mbps)
  spin_stop
  result "Upload" "$up" "$MAG"
  printf '\n'

  [ "$down" != 0 ] && [ "$up" != 0 ]
}

main "$@"
