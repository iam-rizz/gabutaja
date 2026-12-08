#!/usr/bin/env bash
#
# healthcheck.sh - Cek endpoint HTTP berulang kali dan rangkum hasilnya.
#
# Butuh: bash 3.2+, curl, awk, sort, uniq
#
set -euo pipefail
export LC_ALL=C

readonly VERSION="1.0.0"
readonly SCRIPT_NAME="${0##*/}"
readonly TBL_LINE="+------+------+--------+----------+------------------------+"
readonly SUM_LINE="+--------+--------+---------+"

# ------------------------------------------------------------------ defaults
COUNT=10
TIMEOUT=10
INTERVAL=0.5
METHOD="GET"
EXPECT="200"
FORMAT="table"
THRESHOLD=100
INSECURE=0
FOLLOW=0
QUIET=0
COLOR=1
HEADERS=()
URLS=()
CURL_ARGS=()

# ------------------------------------------------------------------ helpers
usage() {
  cat <<EOF
$SCRIPT_NAME v$VERSION - HTTP health check berulang dengan ringkasan

Usage:
  $SCRIPT_NAME [options] <url> [url...]

Options:
  -n, --count N          Jumlah request per URL (default: $COUNT)
  -t, --timeout SEC      Timeout per request, detik (default: $TIMEOUT)
  -i, --interval SEC     Jeda antar request, boleh desimal (default: $INTERVAL)
  -m, --method METHOD    GET atau HEAD (default: $METHOD)
  -e, --expect CODES     Status code sukses, pisahkan koma (default: $EXPECT)
  -H, --header "K: V"    Tambah header, bisa diulang
  -L, --location         Ikuti redirect
  -k, --insecure         Lewati verifikasi sertifikat TLS
  -o, --output FORMAT    table | csv | json (default: $FORMAT)
  -T, --threshold PCT    Minimal % sukses agar exit 0 (default: $THRESHOLD)
  -q, --quiet            Hanya tampilkan ringkasan (format table)
      --no-color         Matikan warna
  -h, --help             Tampilkan bantuan ini
  -V, --version          Tampilkan versi

Exit code:
  0  Semua URL memenuhi threshold
  1  Ada URL di bawah threshold
  2  Argumen tidak valid
  3  curl tidak ditemukan

Contoh:
  $SCRIPT_NAME https://example.com/health
  $SCRIPT_NAME -n 20 -i 1 -e 200,204 https://a.com/health https://b.com/ping
  $SCRIPT_NAME -H "Authorization: Bearer TOKEN" https://api.example.com/health
  $SCRIPT_NAME -o json -T 90 https://example.com/health > hasil.json
EOF
}

die() {
  printf '%s: %s\n' "$SCRIPT_NAME" "$1" >&2
  printf "Jalankan '%s --help' untuk bantuan.\n" "$SCRIPT_NAME" >&2
  exit 2
}

need_arg()    { [[ -n ${2:-} ]] || die "opsi $1 butuh nilai"; }
is_num()      { [[ $1 =~ ^[0-9]+([.][0-9]+)?$ ]]; }
is_expected() { [[ ",$EXPECT," == *",$1,"* ]]; }

json_esc() {
  local s=${1//\\/\\\\}
  s=${s//\"/\\\"}
  printf '%s' "$s"
}

curl_reason() {
  case $1 in
    6)  echo "DNS gagal" ;;
    7)  echo "Koneksi ditolak" ;;
    28) echo "Timeout" ;;
    35) echo "TLS handshake gagal" ;;
    47) echo "Redirect berlebih" ;;
    52) echo "Respons kosong" ;;
    56) echo "Koneksi terputus" ;;
    60) echo "Sertifikat tidak valid" ;;
    *)  echo "curl exit $1" ;;
  esac
}

time_stats() {
  printf '%s\n' "$@" | awk '
    { s += $1; if (NR == 1 || $1 < mn) mn = $1; if ($1 > mx) mx = $1 }
    END { printf "%.3f %.3f %.3f", mn, s / NR, mx }'
}

# ------------------------------------------------------------------ setup
parse_args() {
  while [[ $# -gt 0 ]]; do
    # dukung format --opsi=nilai
    if [[ $1 == --*=* ]]; then
      set -- "${1%%=*}" "${1#*=}" "${@:2}"
    fi
    case $1 in
      -n|--count)     need_arg "$@"; COUNT=$2;     shift 2 ;;
      -t|--timeout)   need_arg "$@"; TIMEOUT=$2;   shift 2 ;;
      -i|--interval)  need_arg "$@"; INTERVAL=$2;  shift 2 ;;
      -m|--method)    need_arg "$@"; METHOD=$(printf '%s' "$2" | tr '[:lower:]' '[:upper:]'); shift 2 ;;
      -e|--expect)    need_arg "$@"; EXPECT=$2;    shift 2 ;;
      -H|--header)    need_arg "$@"; HEADERS+=("$2"); shift 2 ;;
      -o|--output)    need_arg "$@"; FORMAT=$2;    shift 2 ;;
      -T|--threshold) need_arg "$@"; THRESHOLD=$2; shift 2 ;;
      -L|--location)  FOLLOW=1;   shift ;;
      -k|--insecure)  INSECURE=1; shift ;;
      -q|--quiet)     QUIET=1;    shift ;;
      --no-color)     COLOR=0;    shift ;;
      -h|--help)      usage; exit 0 ;;
      -V|--version)   echo "$SCRIPT_NAME $VERSION"; exit 0 ;;
      --)             shift; URLS+=("$@"); break ;;
      -*)             die "opsi tidak dikenal: $1" ;;
      *)              URLS+=("$1"); shift ;;
    esac
  done
}

validate() {
  command -v curl >/dev/null 2>&1 || { printf '%s: curl tidak ditemukan\n' "$SCRIPT_NAME" >&2; exit 3; }
  (( ${#URLS[@]} > 0 ))                   || die "minimal satu URL wajib diisi"
  [[ $COUNT =~ ^[1-9][0-9]*$ ]]           || die "--count harus bilangan bulat > 0"
  is_num "$TIMEOUT"                       || die "--timeout harus angka (contoh: 10 atau 2.5)"
  is_num "$INTERVAL"                      || die "--interval harus angka (contoh: 1 atau 0.5)"
  [[ $THRESHOLD =~ ^(100|[1-9]?[0-9])$ ]] || die "--threshold harus 0-100"
  [[ $METHOD == GET || $METHOD == HEAD ]] || die "--method hanya mendukung GET atau HEAD"
  [[ $EXPECT =~ ^[0-9]{3}(,[0-9]{3})*$ ]] || die "--expect harus berformat 200 atau 200,204"
  case $FORMAT in
    table|csv|json) ;;
    *) die "--output harus table, csv, atau json" ;;
  esac
}

setup_colors() {
  if (( COLOR )) && [[ -t 1 && -z ${NO_COLOR:-} && $FORMAT == table ]]; then
    C_OK=$'\e[32m' C_WARN=$'\e[33m' C_FAIL=$'\e[31m'
    C_DIM=$'\e[2m' C_BOLD=$'\e[1m' C_RST=$'\e[0m'
  else
    C_OK="" C_WARN="" C_FAIL="" C_DIM="" C_BOLD="" C_RST=""
  fi
}

build_curl_args() {
  CURL_ARGS=(-s -o /dev/null -w '%{http_code} %{time_total}' --max-time "$TIMEOUT")
  if [[ $METHOD == HEAD ]]; then CURL_ARGS+=(--head); fi
  if (( INSECURE )); then CURL_ARGS+=(-k); fi
  if (( FOLLOW ));   then CURL_ARGS+=(-L); fi
  local h
  for h in ${HEADERS[@]+"${HEADERS[@]}"}; do
    CURL_ARGS+=(-H "$h")
  done
}

# ------------------------------------------------------------------ core
# Set REQ_CODE, REQ_TIME, REQ_RC
do_request() {
  local out
  REQ_RC=0
  out=$(curl "${CURL_ARGS[@]}" "$1" 2>/dev/null) || REQ_RC=$?
  REQ_CODE=${out%% *}
  REQ_TIME=${out##* }
  [[ $REQ_CODE =~ ^[0-9]{3}$ ]] || REQ_CODE="000"
  is_num "$REQ_TIME" || REQ_TIME=0
}

# Set STATUS, COLOR_CODE, REASON
classify() {
  local code=$1 rc=$2
  if (( rc != 0 )); then
    STATUS="GAGAL"; COLOR_CODE=$C_FAIL; REASON=$(curl_reason "$rc")
  elif is_expected "$code"; then
    STATUS="OK";    COLOR_CODE=$C_OK;   REASON="-"
  else
    STATUS="ERROR"; COLOR_CODE=$C_WARN
    case $code in
      3??) REASON="Redirect" ;;
      4??) REASON="Client error" ;;
      5??) REASON="Server error" ;;
      *)   REASON="Status tidak terduga" ;;
    esac
  fi
}

table_header() {
  echo "$TBL_LINE"
  printf '| %-4s | %-4s | %-6s | %8s | %-22s |\n' "No" "Code" "Status" "Waktu" "Keterangan"
  echo "$TBL_LINE"
}

table_row() {
  # no code status color time reason
  printf '| %-4s | %-4s | %s%-6s%s | %7ss | %-22s |\n' "$1" "$2" "$4" "$3" "$C_RST" "$5" "$6"
}

check_url() {
  local url=$1 i t err cnt code
  local ok=0 passed=1 rows_json="" sep=""
  local -a codes=() durations=()

  if [[ $FORMAT == table ]]; then
    printf '\n%s%s%s\n' "$C_BOLD" "$url" "$C_RST"
    printf '%s%s x%s | timeout %ss | interval %ss | expect %s%s\n' \
      "$C_DIM" "$METHOD" "$COUNT" "$TIMEOUT" "$INTERVAL" "$EXPECT" "$C_RST"
    if (( ! QUIET )); then table_header; fi
  fi

  for (( i = 1; i <= COUNT; i++ )); do
    do_request "$url"
    classify "$REQ_CODE" "$REQ_RC"
    printf -v t '%.3f' "$REQ_TIME"

    if [[ $STATUS == OK ]]; then ok=$((ok + 1)); fi
    codes+=("$REQ_CODE")
    durations+=("$t")

    case $FORMAT in
      table)
        if (( ! QUIET )); then
          table_row "$i" "$REQ_CODE" "$STATUS" "$COLOR_CODE" "$t" "$REASON"
        fi
        ;;
      csv)
        printf '"%s",%d,%s,%s,%s,"%s"\n' "${url//\"/\"\"}" "$i" "$REQ_CODE" "$STATUS" "$t" "$REASON"
        ;;
      json)
        if [[ $REASON == "-" ]]; then err=null; else err="\"$REASON\""; fi
        rows_json+="${sep}{\"no\":$i,\"code\":\"$REQ_CODE\",\"status\":\"$STATUS\",\"time\":$t,\"error\":$err}"
        sep=","
        ;;
    esac

    if (( i < COUNT )); then sleep "$INTERVAL"; fi
  done

  local failed=$((COUNT - ok)) rate tmin tavg tmax code_counts
  rate=$(awk -v o="$ok" -v n="$COUNT" 'BEGIN { printf "%.1f", o * 100 / n }')
  read -r tmin tavg tmax <<<"$(time_stats "${durations[@]}")"
  code_counts=$(printf '%s\n' "${codes[@]}" | sort | uniq -c)
  if (( ok * 100 < THRESHOLD * COUNT )); then passed=0; fi

  case $FORMAT in
    table)
      if (( ! QUIET )); then echo "$TBL_LINE"; fi
      echo
      echo "$SUM_LINE"
      printf '| %-6s | %6s | %7s |\n' "Code" "Jumlah" "Persen"
      echo "$SUM_LINE"
      while read -r cnt code; do
        printf '| %-6s | %6s | %6s%% |\n' "$code" "$cnt" \
          "$(awk -v c="$cnt" -v n="$COUNT" 'BEGIN { printf "%.1f", c * 100 / n }')"
      done <<<"$code_counts"
      echo "$SUM_LINE"

      local verdict vcolor
      if (( passed )); then verdict="PASS"; vcolor=$C_OK; else verdict="FAIL"; vcolor=$C_FAIL; fi
      printf 'Sukses : %d/%d (%s%%) | threshold %s%% [%s%s%s]\n' \
        "$ok" "$COUNT" "$rate" "$THRESHOLD" "$vcolor" "$verdict" "$C_RST"
      printf 'Waktu  : min %ss | avg %ss | max %ss\n' "$tmin" "$tavg" "$tmax"
      ;;
    json)
      local codes_json="" csep="" passed_json=false
      while read -r cnt code; do
        codes_json+="${csep}\"$code\":$cnt"
        csep=","
      done <<<"$code_counts"
      if (( passed )); then passed_json=true; fi
      printf '  {"url":"%s","method":"%s","total":%d,"success":%d,"failed":%d,"success_rate":%s,"threshold":%d,"passed":%s,"time":{"min":%s,"avg":%s,"max":%s},"status_codes":{%s},"requests":[%s]}' \
        "$(json_esc "$url")" "$METHOD" "$COUNT" "$ok" "$failed" "$rate" "$THRESHOLD" \
        "$passed_json" "$tmin" "$tavg" "$tmax" "$codes_json" "$rows_json"
      ;;
  esac

  if (( passed )); then return 0; else return 1; fi
}

# ------------------------------------------------------------------ main
main() {
  trap 'printf "\nDibatalkan.\n" >&2; exit 130' INT

  parse_args "$@"
  validate
  setup_colors
  build_curl_args

  local url first=1 overall=0

  if [[ $FORMAT == csv ]];  then echo "url,no,code,status,time_s,error"; fi
  if [[ $FORMAT == json ]]; then printf '['; fi

  for url in "${URLS[@]}"; do
    if [[ $FORMAT == json ]]; then
      if (( first )); then printf '\n'; else printf ',\n'; fi
    fi
    first=0
    check_url "$url" || overall=1
  done

  if [[ $FORMAT == json ]]; then printf '\n]\n'; fi
  exit "$overall"
}

main "$@"
