#!/bin/bash
# Inventaris versi software untuk pencocokan CVE. HANYA MEMBACA.
# Tidak menginstal, meng-update, me-restart, atau mengubah konfigurasi.
# (dnf/yum bisa menambah baris di log miliknya sendiri saat daftar patch dibaca.)
# Tidak mencetak password, license key, IP, domain, maupun username pelanggan.
#
# pakai: bash inventaris-cve.sh            -> ringkas (enak ditempel ke chat)
#        bash inventaris-cve.sh lengkap    -> ringkas + semua paket terpasang + daftar CVE KernelCare

export LC_ALL=C COMPOSER_ALLOW_SUPERUSER=1
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

judul() { printf '\n[%s]\n' "$1"; }
ada()   { command -v "$1" >/dev/null 2>&1; }
j()     { timeout 20 "$@" 2>&1; }
# kv <label> <baris>  : cetak hanya bila ada isinya
kv()    { [ -n "$2" ] && printf '%s = %s\n' "$1" "$2"; return 0; }
# v <label> <perintah...> : baris pertama output yang memuat angka versi
v() {
  local l=$1; shift
  if [ "${1#/}" != "$1" ]; then [ -x "$1" ] || return 0; else ada "$1" || return 0; fi
  kv "$l" "$(j "$@" | grep -m1 -E '[0-9]+\.[0-9]+' | cut -c1-160)"
}
satu_baris() { tr '\n' ' ' | sed 's/  */ /g; s/ $//'; }

semua_paket() {
  if ada rpm; then
    rpm -qa --qf '%{NAME} %{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n' 2>/dev/null | sed 's/ (none):/ /' | sort
  elif ada dpkg-query; then
    dpkg-query -W -f '${db:Status-Abbrev} ${Package} ${Version} ${Architecture}\n' 2>/dev/null |
      awk '$1 ~ /^ii/ {print $2, $3 "." $4}' | sort
  fi
}

sistem() {
  judul SISTEM
  kv hostname "$(hostname 2>/dev/null)"
  kv os "$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
  kv os_id "$(. /etc/os-release 2>/dev/null; echo "$ID $VERSION_ID (like: $ID_LIKE)")"
  kv rilis "$(cat /etc/redhat-release /etc/debian_version 2>/dev/null | head -1)"
  kv arch "$(uname -m)"
  kv virtualisasi "$(systemd-detect-virt 2>/dev/null)"
  kv uptime_hari "$(awk '{print int($1/86400)}' /proc/uptime 2>/dev/null)"
  kv repo "$(cd /etc/yum.repos.d 2>/dev/null && ls -- *.repo 2>/dev/null | satu_baris)"
  kv repo_apt "$(cd /etc/apt/sources.list.d 2>/dev/null && ls 2>/dev/null | satu_baris)"

  judul KERNEL
  kv kernel_boot "$(uname -r)"
  kv kernel_build "$(uname -v)"
  kv kernel_terpasang "$(echo "$PAKET" | grep -E '^(kernel(-core|-lve|-uek|-ml|-lt)?|linux-image-[^ ]*|proxmox-kernel-[^ ]*|pve-kernel-[^ ]*) ' | satu_baris)"
  kv modul_aktif "$(awk '{print $1}' /proc/modules 2>/dev/null | sort | satu_baris)"
  for s in kernel.unprivileged_bpf_disabled kernel.unprivileged_userns_clone user.max_user_namespaces \
           kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope fs.enforce_symlinksifowner \
           fs.protected_symlinks fs.protected_hardlinks fs.protected_regular; do
    kv "$s" "$(sysctl -n "$s" 2>/dev/null)"
  done
  kv selinux "$(getenforce 2>/dev/null)"
  kv apparmor "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)"

  judul CPU
  kv model "$(awk -F': ' '/^model name/ {print $2; exit}' /proc/cpuinfo)"
  kv microcode "$(awk -F': ' '/^microcode/ {print $2; exit}' /proc/cpuinfo)"
  local f
  for f in /sys/devices/system/cpu/vulnerabilities/*; do
    [ -f "$f" ] && kv "$(basename "$f")" "$(cut -c1-120 "$f")"
  done
  for f in /sys/module/kvm_intel/parameters/nested /sys/module/kvm_amd/parameters/nested; do
    [ -f "$f" ] && kv kvm_nested "$(cat "$f")"
  done
}

kernelcare() {
  local k
  k=$(command -v kcarectl || ls /usr/bin/kcarectl /usr/libexec/kcare/kcarectl 2>/dev/null | head -1)
  judul KERNELCARE
  if [ -z "$k" ]; then echo "tidak terpasang"; return; fi
  kv versi "$(j "$k" --version | head -1)"
  # Kernel efektif: inilah yang dipakai untuk mencocokkan CVE kernel, bukan uname -r
  kv kernel_efektif "$(j "$k" --uname | tail -1)"
  j "$k" --info | cut -c1-200
  kv konfigurasi "$(grep -hE '^(AUTO_UPDATE|LIB_AUTO_UPDATE|PATCH_TYPE|PREFIX|UPDATE_POLICY|UPDATE_DELAY|STICKY_PATCH)=' /etc/sysconfig/kcare/kcare.conf 2>/dev/null | satu_baris)"
  if ada libcare-ctl || echo "$PAKET" | grep -q '^libcare'; then
    echo "-- libcare (patch glibc/openssl)"
    j "$k" --lib-info | cut -c1-200 | head -40
  fi
  local cve
  cve=$(timeout 60 "$k" --patch-info 2>/dev/null | grep -oE 'CVE-[0-9]{4}-[0-9]+' | sort -u)
  kv jumlah_cve_dipatch "$(printf '%s' "$cve" | grep -c .)"
  [ "$MODE" = lengkap ] && [ -n "$cve" ] && { echo "-- cve_dipatch_kernelcare"; echo "$cve" | satu_baris; echo; }
}

virtualizor() {
  [ -d /usr/local/virtualizor ] || return 0
  judul VIRTUALIZOR
  # Hanya kunci version/patch yang diambil; file ini juga berisi kredensial
  kv versi "$(grep -hoE "\['(version|patch)'\][[:space:]]*=[[:space:]]*['\"]?[0-9.]+" \
    /usr/local/virtualizor/globals.php /usr/local/virtualizor/universal.php 2>/dev/null | tr -d "[]'\"" | sort -u | satu_baris)"
  v emps_php   /usr/local/emps/bin/php -v
  v emps_nginx /usr/local/emps/sbin/nginx -v
  v emps_mysql /usr/local/emps/bin/mysqld --version
  v emps_mariadb /usr/local/emps/bin/mariadbd --version
  v emps_openssl /usr/local/emps/bin/openssl version
  local d
  for d in kvm lxc openvz vzo vzk xen xcp proxk proxl proxo; do
    [ -d "/var/virtualizor/$d" ] || continue
    kv "template_$d" "$(cd "/var/virtualizor/$d" && ls -p 2>/dev/null | grep -v / | head -80 | satu_baris)"
  done
}

virtualisasi() {
  judul HYPERVISOR
  v qemu_kvm /usr/libexec/qemu-kvm --version
  v qemu qemu-system-x86_64 --version
  v libvirtd libvirtd --version
  v lxc lxc-info --version
  v lxd lxd --version
  v incus incus --version
  v proxmox pveversion
  v vzctl vzctl --version
  v openvswitch ovs-vsctl --version
  v haproxy haproxy -v
  v dnsmasq dnsmasq --version
  v iptables iptables --version
  v nft nft --version
  v zfs zfs version
  v lvm lvm version
  v ceph ceph --version
  v docker docker --version
  v containerd containerd --version
  v runc runc --version
  v podman podman --version
  kv jumlah_vm_qemu "$(ps -eo comm= 2>/dev/null | grep -cE '^(qemu|kvm$)')"
  kv jumlah_container_lxc "$(ada lxc-ls && j lxc-ls --running -1 | grep -c .)"
}

cloudlinux() {
  [ -e /etc/cloudlinux-release ] || [ -d /usr/share/lve ] || [ -d /usr/share/cagefs ] || return 0
  judul CLOUDLINUX
  kv rilis "$(cat /etc/cloudlinux-release 2>/dev/null | head -1)"
  ada cldetect && kv edisi "$(j cldetect --detect-edition | head -1)"
  v lvectl lvectl version
  ada cagefsctl && kv cagefs "$(j cagefsctl --cagefs-status | head -1)"
}

directadmin() {
  local da=/usr/local/directadmin
  [ -d $da ] || return 0
  judul DIRECTADMIN
  if [ -x $da/directadmin ]; then
    kv versi "$(j $da/directadmin v | grep -m1 -E '[0-9]+\.[0-9]+' | cut -c1-160)"
  fi
  echo "-- opsi custombuild (yang relevan saja)"
  grep -hE '^(php[0-9]+_(release|mode)|webserver|mysql_inst|mysql|mariadb|mysql_force_compile|apache_ver|apache_mpm|mod_ruid2|modsecurity|modsecurity_ruleset|ftpd|exim|dovecot|spamd|rspamd|clamav|roundcube|squirrelmail|phpmyadmin|redis|unit|imunify360|imagick|ioncube|userdir_access|harden_symlinks_patch|cloudlinux|cagefs|autover|updates|da_autoupdate|custombuild)=' \
    $da/custombuild/options.conf 2>/dev/null
  echo "-- plugin directadmin"
  local p
  for p in $da/plugins/*/plugin.conf; do
    [ -f "$p" ] && echo "$(basename "$(dirname "$p")"): $(grep -E '^(version|active|installed)=' "$p" | satu_baris)"
  done
  echo "-- aplikasi web bawaan"
  local n
  for n in phpMyAdmin roundcube squirrelmail; do
    [ -e "/var/www/html/$n" ] && kv "$n" "$(basename "$(readlink -f "/var/www/html/$n")")"
  done
  kv roundcube_versi "$(grep -hoE "RCMAIL_VERSION', *'[^']+" /var/www/html/roundcube/program/include/iniset.php 2>/dev/null | sed "s/.*'//")"
  kv phpmyadmin_versi "$(grep -hoE -m1 "VERSION *= *'[0-9.]+" /var/www/html/phpMyAdmin/libraries/classes/Version.php /var/www/html/phpMyAdmin/src/Version.php 2>/dev/null | head -1 | sed "s/.*'//")"
}

bahasa() {
  local b
  judul PHP
  for b in /usr/local/php*/bin/php /opt/alt/php*/usr/bin/php /opt/remi/php*/root/usr/bin/php /opt/cpanel/ea-php*/root/usr/bin/php /usr/local/bin/php /usr/bin/php[0-9]* /usr/bin/php; do
    case $b in *phpize*|*php-config*|*phpdbg*|*phar*) continue;; esac
    [ -x "$b" ] || continue
    kv "$b" "$(j "$b" -v | grep -m1 -E '^PHP [0-9]' | cut -c1-90)"
    [ "$MODE" = lengkap ] && kv "  ekstensi" "$(j "$b" -m | grep -vE '^\[|^$|Warning|Notice' | sort -u | satu_baris)"
  done
  judul PYTHON
  for b in /usr/libexec/platform-python /usr/bin/python[23] /usr/bin/python[23].[0-9] /usr/bin/python3.[0-9][0-9] /usr/local/bin/python3.[0-9] /usr/local/bin/python3.[0-9][0-9] \
           /opt/alt/python*/bin/python[23].[0-9] /opt/alt/python*/bin/python3.[0-9][0-9]; do
    [ -x "$b" ] && kv "$b" "$(j "$b" -V | head -1)"
  done
  judul NODEJS
  for b in /usr/bin/node /usr/local/bin/node /opt/alt/alt-nodejs*/root/usr/bin/node /opt/nodejs*/bin/node /usr/local/node*/bin/node; do
    [ -x "$b" ] && kv "$b" "$(j "$b" -v | head -1)"
  done
  judul RUBY_DAN_LAINNYA
  for b in /usr/bin/ruby /opt/alt/ruby*/bin/ruby /opt/alt/ruby*/usr/bin/ruby; do
    [ -x "$b" ] && kv "$b" "$(j "$b" -v | head -1 | cut -c1-80)"
  done
  v perl perl -e 'print "$^V\n"'
  v java java -version
  v go go version
  v gcc gcc --version
  v composer composer --version --no-ansi
  v wp_cli wp --version --allow-root
}

layanan() {
  judul WEB_SERVER
  v litespeed /usr/local/lsws/bin/lshttpd -v
  if ada httpd; then
    v apache httpd -v
    kv apache_modul "$(j httpd -M | awk '/_module/ {print $1}' | sort | satu_baris)"
  elif ada apache2ctl; then
    v apache apache2ctl -v
    kv apache_modul "$(j apache2ctl -M | awk '/_module/ {print $1}' | sort | satu_baris)"
  fi
  v nginx nginx -v
  v varnish varnishd -V
  judul DATABASE_DAN_CACHE
  local b
  for b in mariadbd mysqld; do
    if ada $b; then v "$b" $b --version
    elif [ -x /usr/libexec/$b ]; then v "$b" /usr/libexec/$b --version
    elif [ -x /usr/local/mysql/bin/$b ]; then v "$b" /usr/local/mysql/bin/$b --version; fi
  done
  v mysql_client mysql --version
  v postgresql postgres --version
  v psql psql --version
  v mongodb mongod --version
  v redis redis-server --version
  v valkey valkey-server --version
  v memcached memcached -V
  judul MAIL
  v exim exim -bV
  v postfix postconf -h mail_version
  v dovecot dovecot --version
  v spamassassin spamassassin -V
  v rspamd rspamd --version
  v clamav clamscan -V
  judul FTP_DNS
  v proftpd proftpd -v
  v pureftpd pure-ftpd --help
  v bind named -v
  v powerdns pdns_server --version
  judul KEAMANAN
  v csf csf -v
  v imunify360 imunify360-agent version
  v imunify_av imunify-antivirus version
  v fail2ban fail2ban-client --version
  v maldet maldet --version
  v crowdsec cscli version
}

dasar() {
  judul KOMPONEN_DASAR
  v openssh ssh -V
  v openssl openssl version
  v glibc ldd --version
  kv systemd "$(ada systemctl && j systemctl --version | head -1)"
  v sudo sudo -V
  v polkit pkexec --version
  v bash bash --version
  v curl curl --version
  v wget wget --version
  v git git --version
  v rsync rsync --version
  v screen screen --version
  v tmux tmux -V
  v imagemagick convert -version
  v ghostscript gs --version
  v ffmpeg ffmpeg -version
  v snmpd snmpd -v
  v zabbix zabbix_agentd -V
  v webmin cat /etc/webmin/version
}

port_terbuka() {
  judul PORT_LISTEN
  echo "(proses/protokol: port; publik = terbuka di luar loopback, belum memperhitungkan firewall)"
  ada ss || { echo "ss tidak ada"; return; }
  ss -lntup 2>/dev/null | awk 'NR>1 && ($1=="tcp" || $1=="udp") {
      alamat=$5; port=alamat; sub(/.*:/, "", port); sub(/:[^:]*$/, "", alamat)
      nama="?"; if (match($0, /\(\("[^"]+"/)) nama=substr($0, RSTART+3, RLENGTH-4)
      skop=(alamat ~ /^(\[::1\]|127\.|\[::ffff:127\.)/) ? "lokal" : "publik"
      k=skop " " nama "/" $1
      if (!((k, port) in lihat)) { lihat[k, port]=1; n[k]++; if (n[k] <= 25) daftar[k]=daftar[k] " " port }
    }
    END { for (k in n) print k ":" daftar[k] (n[k] > 25 ? " ... (total " n[k] ")" : "") }' | sort
}

paket() {
  judul PAKET_KUNCI
  echo "(versi-rilis distro; penting karena RHEL/CloudLinux/Debian mem-backport patch tanpa menaikkan versi)"
  echo "$PAKET" | grep -E '^(kernelcare|kcare|libcare|qemucare|lve|lvemanager|lve-utils|lve-stats|cagefs|alt-python-cllib|cl-|cloudlinux|governor-mysql|db-governor|mod_lsapi|liblsapi|alt-php[0-9]+ |alt-php[0-9]+-cli |alt-python[0-9]+ |alt-nodejs[0-9]+ |alt-nodejs[0-9]+-nodejs |alt-ruby[0-9]+ |qemu|libvirt|seabios|edk2|OVMF|lxc|lxd|vzctl|ploop|criu|openvswitch|haproxy|dnsmasq|dhcp-server|isc-dhcp-server|bind |bind9 |glibc |libc6 |openssl |openssl-libs |libssl|openssh-server |sudo |polkit |policykit-1 |polkitd |systemd |bash |curl |libcurl |xz |xz-libs |liblzma5 |zlib|expat |libexpat1 |libxml2|krb5-libs |gnutls |libgnutls30|MariaDB-server|mariadb-server|mysql-server|mysql-community-server|cl-MariaDB|exim|dovecot|httpd |apache2 |nginx |litespeed|openlitespeed|redis |valkey |postgresql[0-9]*-server|ImageMagick|imagemagick |ghostscript |rsync |microcode_ctl |intel-microcode |amd64-microcode |linux-firmware |imunify|ea-|jetbackup|jetapps|acronis|cdp-agent|veeam|zabbix-agent|net-snmp |snmpd |webmin )'
  kv jumlah_paket "$(printf '%s\n' "$PAKET" | grep -c .)"
}

patch_tertunda() {
  judul PATCH_KEAMANAN_TERTUNDA
  local alat hasil rc
  if ada dnf; then alat=dnf; elif ada yum; then alat=yum; fi
  if [ -n "$alat" ]; then
    echo "(dari cache $alat lokal, tanpa akses jaringan; kosong bukan berarti sudah aman)"
    hasil=$(timeout 90 $alat -q -C updateinfo list cves 2>&1); rc=$?
    if [ $rc -ne 0 ]; then echo "gagal membaca cache (kode $rc): $(echo "$hasil" | head -1 | cut -c1-160)"; return; fi
    hasil=$(echo "$hasil" | grep -E '^ *CVE-' | sort -u)
    kv jumlah "$(printf '%s' "$hasil" | grep -c .)"
    if [ "$MODE" = lengkap ]; then echo "$hasil"; else echo "$hasil" | head -40; fi
  elif ada apt-get; then
    echo "(simulasi dari cache apt lokal; kosong bukan berarti sudah aman)"
    hasil=$(timeout 90 apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | awk '/^Inst / && /[Ss]ecurity/ {print $2, $3, $4}' | sort -u)
    kv jumlah "$(printf '%s' "$hasil" | grep -c .)"
    if [ "$MODE" = lengkap ]; then echo "$hasil"; else echo "$hasil" | head -40; fi
  else
    echo "dnf/yum/apt tidak ada"
  fi
}

utama() {
  MODE=${1:-ringkas}
  case $MODE in ringkas|lengkap) ;; *) echo "pakai: bash inventaris-cve.sh [ringkas|lengkap]" >&2; return 2;; esac
  [ "$(id -u)" = 0 ] || echo "PERINGATAN: bukan root, sebagian data akan kosong" >&2
  PAKET=$(semua_paket)
  echo "===== INVENTARIS CVE v1 | mode=$MODE | $(date -u +%Y-%m-%dT%H:%M:%SZ) ====="
  sistem; kernelcare; virtualizor; virtualisasi; cloudlinux; directadmin
  bahasa; layanan; dasar; port_terbuka; paket; patch_tertunda
  if [ "$MODE" = lengkap ]; then judul SEMUA_PAKET; echo "$PAKET"; fi
  printf '\n===== SELESAI =====\n'
}

# Dibungkus fungsi + stdin ditutup supaya aman dijalankan lewat: ssh host 'bash -s' < skrip
utama "$@" </dev/null
