#!/bin/bash
# inventaris-cve.sh - Inventaris versi software server untuk pencocokan CVE.
#
# HANYA MEMBACA: tidak menginstal, meng-update, me-restart, atau mengubah konfigurasi.
# (dnf/yum bisa menambah baris di log miliknya sendiri saat daftar patch dibaca.)
# Tidak mencetak password, license key, IP, domain, maupun username pelanggan.
#
# Hasil disimpan ke ~/inventaris-<hostname>.txt, layar hanya menampilkan progres.
#
# pakai: bash inventaris-cve.sh             -> lengkap (bawaan)
#        bash inventaris-cve.sh ringkas     -> tanpa daftar semua paket dan daftar CVE KernelCare
#        NO_COLOR=1 bash inventaris-cve.sh  -> tanpa warna

VERSI=2.4
export LC_ALL=C COMPOSER_ALLOW_SUPERUSER=1
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

judul() { printf '\n[%s]\n' "$1"; }
ada()   { command -v "$1" >/dev/null 2>&1; }
j()     { timeout -k 5 20 "$@" 2>&1; }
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
    # Database rpm yang rusak sebagian melewatkan paket tetapi tetap keluar dengan kode 0,
    # jadi pesan galat apa pun dari rpm berarti daftarnya tidak bisa dipercaya
    local rc
    set -o pipefail
    rpm -qa --qf '%{NAME} %{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n' 2>"$SEMENTARA.rpm" | sed 's/ (none):/ /' | sort
    rc=$?
    if [ -s "$SEMENTARA.rpm" ]; then cat "$SEMENTARA.rpm" >>"$SEMENTARA.err"; rc=1; fi
    rm -f "$SEMENTARA.rpm"
    return $rc
  elif ada dpkg-query; then
    dpkg-query -W -f '${db:Status-Abbrev} ${Package} ${Version} ${Architecture}\n' 2>/dev/null |
      awk '$1 ~ /^ii/ {print $2, $3 "." $4}' | sort
  fi
}

# Repo yang menyala saja, satu nama per baris. Tanpa enabled= berarti menyala.
# Berkas yang tidak bisa dibaca (misalnya symlink putus) dilewati tanpa menggagalkan daftar.
repo_aktif() {
  local f
  for f in /etc/yum.repos.d/*.repo; do
    [ -r "$f" ] || continue
    awk -F= '
      function cetak() { if (n && e) print n }
      /^\[/ { cetak(); n = $0; gsub(/[][]/, "", n); gsub(/\r/, "", n); e = 1; next }
      /^[ \t]*enabled[ \t]*=/ {
        v = $2; gsub(/\r/, "", v); sub(/^[ \t]+/, "", v); sub(/[ \t#].*$/, "", v); v = tolower(v)
        e = (v !~ /^(0|false|no|off)$/)
      }
      END { cetak() }' "$f" 2>/dev/null
  done | sort -u
}

# Di dalam container, secure boot yang terbaca adalah milik host: baris tidak ditulis
# systemd 239 (EL8) tidak mengenali Docker, jadi berkas penanda tetap diperiksa
en_kontainer() {
  { ada systemd-detect-virt && systemd-detect-virt -cq 2>/dev/null; } ||
    [ -e /.dockerenv ] || [ -e /run/.containerenv ]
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
  kv repo_aktif "$(repo_aktif | satu_baris)"
  kv repo_apt "$(cd /etc/apt/sources.list.d 2>/dev/null && ls 2>/dev/null | satu_baris)"

  judul KERNEL
  kv kernel_boot "$(uname -r)"
  kv kernel_build "$(uname -v)"
  kv kernel_terpasang "$(echo "$PAKET" | grep -E '^(kernel(-core|-lve|-uek|-ml|-lt)?|linux-image-[^ ]*|proxmox-kernel-[^ ]*|pve-kernel-[^ ]*) ' | satu_baris)"
  if en_kontainer || [ ! -e /sys/firmware ]; then
    :
  elif [ -d /sys/firmware/efi ]; then
    kv secure_boot "$(od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | awk '{print ($NF == 1) ? "aktif" : "mati"; exit}')"
  else
    kv secure_boot "mati (boot BIOS)"
  fi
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
  local info rc cve
  info=$(timeout 60 "$k" --patch-info 2>/dev/null); rc=$?
  cve=$(printf '%s\n' "$info" | grep -oE 'CVE-[0-9]{4}-[0-9]+' | sort -u)
  # Perintah yang gagal bisa kosong atau hanya sebagian. Tanpa jumlah, aplikasi tahu datanya tidak bisa dipakai.
  if [ "$rc" != 0 ]; then kv galat_patch_info "kcarectl --patch-info gagal, kode $rc"; return 0; fi
  kv jumlah_cve_dipatch "$(printf '%s' "$cve" | grep -c .)"
  [ "$MODE" = lengkap ] && [ -n "$cve" ] && { echo "-- cve_dipatch_kernelcare"; echo "$cve" | satu_baris; echo; }
}

# Kernel OpenVZ 7 ditambal ReadyKernel lewat kpatch. Yang dicatat patch yang aktif, bukan paket yang terpasang.
patch_openvz() {
  case "$(uname -r)" in *.vz7.*) ;; *) return 0;; esac
  judul READYKERNEL
  local m
  m=$(awk '{print $1}' /proc/modules 2>/dev/null | grep -iE 'kpatch|readykernel' | sort | satu_baris)
  kv modul "${m:-tidak ada}"
  if ada readykernel; then
    echo "-- readykernel info"
    j readykernel info | cut -c1-200 | head -20
  else
    echo "perintah readykernel tidak ada"
  fi
}

virtualizor() {
  [ -d /usr/local/virtualizor ] || return 0
  judul VIRTUALIZOR
  # Hanya kunci version/patch yang diambil; file ini juga berisi kredensial
  kv versi "$(grep -hoE "\['(version|patch)'\][[:space:]]*=[[:space:]]*['\"]?[0-9.]+" \
    /usr/local/virtualizor/globals.php /usr/local/virtualizor/universal.php 2>/dev/null | tr -d "[]'\" " | sort -ru | satu_baris)"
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
  n=$(readlink -f /var/www/html/roundcube)   # Roundcube 1.7+ menunjuk ke subfolder public_html
  kv roundcube_versi "$(grep -hoE "RCMAIL_VERSION', *'[^']+" "$n/program/include/iniset.php" "$n/../program/include/iniset.php" 2>/dev/null | head -1 | sed "s/.*'//")"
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
  v nginx_unit unitd --version
  # Versinya hanya tertulis di dalam modul Apache. Dibaca sebagai teks, modulnya tidak dijalankan.
  local m
  m=$(grep -rhoE '^[[:space:]]*LoadModule[[:space:]]+security2_module[[:space:]]+[^[:space:]]+' /etc/httpd/conf /etc/httpd/conf.modules.d 2>/dev/null | awk '{print $3; exit}' | tr -d '"')
  # Modul yang tidak dimuat Apache tidak dilaporkan, karena bisa sisa dari versi lama.
  case $m in ''|/*) ;; *) m=/etc/httpd/$m;; esac
  [ -n "$m" ] && kv modsecurity "$(grep -aohm1 'ModSecurity for Apache/[0-9][0-9.]*' "$m" 2>/dev/null | head -1 | sed 's|.*/||')"
  judul DATABASE_DAN_CACHE
  local b pid exe
  # Versi yang berjalan bisa berbeda dari biner di PATH. Hanya biner sistem milik root yang
  # dijalankan: proses bernama sama bisa berasal dari pelanggan atau container.
  for pid in $(pgrep -x 'mariadbd|mysqld' 2>/dev/null); do
    [ "$(readlink "/proc/$pid/ns/pid")" = "$(readlink /proc/self/ns/pid)" ] || continue
    exe=$(readlink "/proc/$pid/exe"); b=${exe% (deleted)}
    case $b in /usr/sbin/*|/usr/libexec/*|/usr/local/mysql*/bin/*|/usr/local/mariadb*/bin/*) ;; *) continue;; esac
    [ "$(stat -c %u "$b" 2>/dev/null)" = 0 ] || continue
    kv database_berjalan "$(j "$b" --version | grep -m1 'Ver ' | cut -c1-120)"
    [ "$b" = "$exe" ] || echo "database_catatan = biner sudah diganti tetapi layanan belum di-restart"
    break
  done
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
  local b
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
  # Sisa CustomBuild, yang tetap dipakai PHP sampai dihapus. Yang tidak ada ikut ditulis, supaya penghapusannya terbukti.
  if [ -x /usr/local/bin/magick ] || [ -x /usr/local/bin/convert ]; then
    for b in /usr/local/bin/magick /usr/local/bin/convert; do [ -x "$b" ] && break; done
    b=$(j "$b" -version | grep -m1 -oE 'ImageMagick [0-9]+\.[0-9.-]+' | cut -d' ' -f2)
    kv imagemagick_lokal "${b:-tidak terbaca}"
  elif ls /usr/local/lib*/libMagickCore-*.so* >/dev/null 2>&1; then
    echo "imagemagick_lokal = tidak terbaca"
  else
    echo "imagemagick_lokal = tidak ada"
  fi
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
      nama="?"; if (match($0, /\(\("[^"]+"/)) nama=substr($0, RSTART+3, RLENGTH-4); sub(/[ (:\/].*/, "", nama); if (nama == "") nama="(disamarkan)"
      skop=(alamat ~ /^(\[::1\]|127\.|\[::ffff:127\.)/) ? "lokal" : "publik"
      k=skop " " nama "/" $1
      if (!((k, port) in lihat)) { lihat[k, port]=1; n[k]++; if (n[k] <= 25) daftar[k]=daftar[k] " " port }
    }
    END { for (k in n) print k ":" daftar[k] (n[k] > 25 ? " ... (total " n[k] ")" : "") }' | sort
}

paket() {
  judul PAKET_KUNCI
  [ "${PAKET_RC:-0}" = 0 ] || kv daftar_paket "tidak lengkap, rpm melaporkan galat"
  echo "(versi-rilis distro; penting karena RHEL/CloudLinux/Debian mem-backport patch tanpa menaikkan versi)"
  echo "$PAKET" | grep -E '^(kernelcare|kcare|libcare|qemucare|lve|lvemanager|lve-utils|lve-stats|cagefs|alt-python-cllib|cl-|cloudlinux|governor-mysql|db-governor|mod_lsapi|liblsapi|alt-php[0-9]+ |alt-php[0-9]+-cli |alt-python[0-9]+ |alt-nodejs[0-9]+ |alt-nodejs[0-9]+-nodejs |alt-ruby[0-9]+ |qemu|libvirt|seabios|edk2|OVMF|lxc|lxd|vzctl|ploop|criu|openvswitch|haproxy|dnsmasq|dhcp-server|isc-dhcp-server|bind |bind9 |glibc |libc6 |openssl |openssl-libs |libssl|openssh-server |sudo |polkit |policykit-1 |polkitd |systemd |bash |curl |libcurl |xz |xz-libs |liblzma5 |zlib|expat |libexpat1 |libxml2|krb5-libs |gnutls |libgnutls30|MariaDB-server|mariadb-server|mysql-server|mysql-community-server|cl-MariaDB|exim|dovecot|httpd |apache2 |nginx |litespeed|openlitespeed|redis |valkey |postgresql[0-9]*-server|ImageMagick|imagemagick |ghostscript |rsync |microcode_ctl |intel-microcode |amd64-microcode |linux-firmware |imunify|ea-|jetbackup|jetapps|acronis|cdp-agent|veeam|zabbix-agent|net-snmp |snmpd |webmin )'
  kv jumlah_paket "$(printf '%s\n' "$PAKET" | grep -c .)"
}

paket_modul() {
  # Cabang modul dibutuhkan supaya nodejs 18 tidak dibandingkan dengan advisory nodejs 20
  ada rpm || return 0
  judul PAKET_MODUL
  rpm -qa --qf '%{NAME} %{MODULARITYLABEL}\n' 2>/dev/null | grep -v ' (none)$' | sort -u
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

semua_paket_cetak() { judul SEMUA_PAKET; echo "$PAKET"; }

# ------------------------------------------------------------------ tampilan
siapkan_layar() {
  TTY=0; LEBAR=200
  M=; H=; K=; B=; A=; T=; N=
  OK='[ok]'; LEWAT='[--]'; GARIS='|'
  [ -t 1 ] || return 0
  LEBAR=$({ tput cols 2>/dev/tty; } 2>/dev/null); case $LEBAR in ''|*[!0-9]*) LEBAR=80;; esac
  case ${TERM:-dumb} in dumb) return 0;; esac
  TTY=1
  if [ -z "$NO_COLOR" ]; then
    M=$'\e[31m'; H=$'\e[32m'; K=$'\e[33m'; B=$'\e[36m'; A=$'\e[90m'; T=$'\e[1m'; N=$'\e[0m'
  fi
  if [ "$TERM" = linux ]; then BINGKAI=('|' '/' '-' '\'); return 0; fi
  BINGKAI=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
  OK='✔'; LEWAT='–'; GARIS='│'
}

spanduk() {
  printf '%s' "$B$T"
  cat <<'ART'

   ___  _  _ __   __ ___  _  _  _____    _    ___  ___  ___
  |_ _|| \| |\ \ / /| __|| \| ||_   _|  /_\  | _ \|_ _|/ __|
   | | | .` | \ V / | _| | .` |  | |   / _ \ |   / | | \__ \
  |___||_|\_|  \_/  |___||_|\_|  |_|  /_/ \_\|_|_\|___||___/
ART
  printf '%s\n  %sCVE v%s%s  %s|  mode %s  |  hanya membaca, tidak mengubah server%s\n\n' "$N" "$T" "$VERSI" "$N" "$A" "$MODE" "$N"
}

# ambil <SEKSI> <kunci> : nilai pertama "kunci = nilai" di seksi tersebut
ambil() {
  awk -v s="[$1]" -v k="$2 = " '/^\[[A-Z_]+\]$/ {di=($0==s); next}
    di && index($0, k)==1 {print substr($0, length(k)+1); exit}' "$SEMENTARA"
}
punya_seksi() { grep -qxF "[$1]" "$SEMENTARA"; }
# versi_dari <SEKSI> : semua angka versi unik di seksi, urut
versi_dari() {
  awk -v s="[$1]" '/^\[[A-Z_]+\]$/ {di=($0==s); next} di && / = / && !/ekstensi/ {
    sub(/^.* = /, ""); if (match($0, /[0-9]+\.[0-9]+(\.[0-9]+)?/)) print substr($0, RSTART, RLENGTH)}' "$SEMENTARA" |
    sort -uV | satu_baris
}

# rincian <fungsi> : satu kalimat temuan untuk ditampilkan di layar; kosong = tidak ada di server ini
rincian() {
  local n
  case $1 in
    sistem) echo "$(ambil SISTEM os) | $(ambil KERNEL kernel_boot)";;
    kernelcare)
      [ -n "$(ambil KERNELCARE versi)$(ambil KERNELCARE kernel_efektif)" ] &&
        { n=$(ambil KERNELCARE jumlah_cve_dipatch); [ -n "$n" ] && n="$n CVE di-patch"
          echo "${n:-daftar CVE tidak terbaca} | $(ambil KERNELCARE kernel_efektif)"; };;
    patch_openvz)
      n=$(ambil READYKERNEL modul); [ "$n" = "tidak ada" ] && n="tidak ada patch yang aktif"
      echo "$n";;
    virtualizor) punya_seksi VIRTUALIZOR && echo "terdeteksi $(ambil VIRTUALIZOR versi)";;
    virtualisasi)
      n=$(awk '/^\[[A-Z_]+\]$/ {di=($0=="[HYPERVISOR]"); next} di && / = / && !/^jumlah_/ {print $1}' "$SEMENTARA" | satu_baris)
      [ -n "$n" ] && echo "$n | $(ambil HYPERVISOR jumlah_vm_qemu) VM QEMU jalan";;
    cloudlinux) punya_seksi CLOUDLINUX && echo "$(ambil CLOUDLINUX rilis)";;
    directadmin) punya_seksi DIRECTADMIN && echo "$(ambil DIRECTADMIN versi)";;
    bahasa)
      echo "$(versi_dari PHP | wc -w) versi PHP | $(versi_dari PYTHON | wc -w) Python | $(versi_dari NODEJS | wc -w) Node.js";;
    layanan) awk '/^\[[A-Z_]+\]$/ {di=($0 ~ /WEB_SERVER|DATABASE|MAIL|FTP_DNS|KEAMANAN/ && $0 !~ /PATCH/); next}
               di && / = / && !/apache_modul|mysql_client|psql/ {print $1}' "$SEMENTARA" | satu_baris;;
    dasar) echo "openssl $(ambil KOMPONEN_DASAR openssl | grep -oE '[0-9]+\.[0-9.]+[a-z]*' | head -1) | glibc $(ambil KOMPONEN_DASAR glibc | awk '{print $NF}')";;
    port_terbuka) if ada ss; then echo "$(grep -c '^publik ' "$SEMENTARA") layanan terbuka di luar loopback"; else echo "perintah ss tidak ada"; fi;;
    paket) echo "$(ambil PAKET_KUNCI jumlah_paket) paket terpasang";;
    paket_modul)
      n=$(sed -n '/^\[PAKET_MODUL\]$/,/^\[/p' "$SEMENTARA" | grep -c ' ')
      punya_seksi PAKET_MODUL && echo "$n paket berasal dari modul";;
    patch_tertunda)
      n=$(ambil PATCH_KEAMANAN_TERTUNDA jumlah)
      if [ -n "$n" ]; then echo "$n menunggu (menurut cache lokal)"; else echo "tidak terbaca, lihat file hasil"; fi;;
    semua_paket_cetak) echo "ditulis ke file";;
  esac
}

# langkah <fungsi> <label> : jalankan satu seksi ke file, tampilkan progresnya di layar
langkah() {
  local mulai=$SECONDS i=0 info waktu
  NO=$((NO+1))
  "$1" >>"$SEMENTARA" 2>>"$SEMENTARA.err" &
  ANAK=$!
  if [ "$TTY" = 1 ]; then
    while kill -0 "$ANAK" 2>/dev/null; do
      printf '\r  %s%s%s  %s%2d/%d%s  %s ' "$B" "${BINGKAI[i++ % ${#BINGKAI[@]}]}" "$N" "$A" "$NO" "$TOTAL" "$N" "$2"
      sleep 0.1
    done
    printf '\r\e[K'
  fi
  wait "$ANAK" 2>/dev/null; ANAK=
  waktu=$((SECONDS-mulai))s
  info=$(rincian "$1")
  if [ -n "$info" ]; then
    printf '  %s%s%s  %s%2d/%d%s  %-22s %s%4s%s  %s\n' "$H" "$OK" "$N" "$A" "$NO" "$TOTAL" "$N" "$2" "$A" "$waktu" "$N" "${info:0:$((LEBAR > 60 ? LEBAR-44 : 20))}"
  else
    printf '  %s%s  %2d/%d  %-22s %4s  tidak ada di server ini%s\n' "$A" "$LEWAT" "$NO" "$TOTAL" "$2" "$waktu" "$N"
  fi
}

baris() { [ -n "$2" ] && printf '  %s%s%s %-15s %s\n' "$B" "$GARIS" "$N" "$1" "${2:0:$((LEBAR > 60 ? LEBAR-22 : 40))}"; return 0; }

ringkasan() {
  local peran= tunda warna=
  punya_seksi VIRTUALIZOR && peran="$peran + Virtualizor"
  punya_seksi DIRECTADMIN && peran="$peran + DirectAdmin"
  punya_seksi CLOUDLINUX  && peran="$peran + CloudLinux"
  [ -n "$(ambil KERNELCARE versi)" ] && peran="$peran + KernelCare"
  tunda=$(ambil PATCH_KEAMANAN_TERTUNDA jumlah)
  [ "${tunda:-0}" -gt 0 ] 2>/dev/null && warna=$K
  printf '\n  %sRINGKASAN%s\n' "$T" "$N"
  baris Hostname "$NAMA"
  baris Peran "${peran# + }"
  baris OS "$(ambil SISTEM os)"
  baris Kernel "$(ambil KERNEL kernel_boot)"
  baris "Kernel efektif" "$(ambil KERNELCARE kernel_efektif)"
  baris Virtualizor "$(ambil VIRTUALIZOR versi)"
  baris PHP "$(versi_dari PHP)"
  baris Python "$(versi_dari PYTHON)"
  baris Node.js "$(versi_dari NODEJS)"
  baris Database "$(ambil DATABASE_DAN_CACHE database_berjalan)"
  printf '  %s%s%s %-15s %s%s%s\n' "$B" "$GARIS" "$N" "Patch tertunda" "$warna" "${tunda:-tidak terbaca}" "$N"
}

bersihkan() {
  [ -n "$ANAK" ] && { pkill -P "$ANAK"; kill "$ANAK"; } 2>/dev/null
  rm -f "$SEMENTARA" "$SEMENTARA.err" "$SEMENTARA.rpm"
  [ "$TTY" = 1 ] && printf '\r\e[K'
  printf '  %sDibatalkan, tidak ada file yang disimpan.%s\n' "$M" "$N"
  exit 130
}

utama() {
  MODE=${1:-lengkap}
  case $MODE in ringkas|lengkap) ;; *) echo "pakai: bash inventaris-cve.sh [lengkap|ringkas]" >&2; return 2;; esac
  siapkan_layar
  NAMA=$(hostname 2>/dev/null); NAMA=${NAMA:-$(uname -n)}
  HASIL=${HOME:-/root}/inventaris-$(printf '%s' "$NAMA" | tr -c 'A-Za-z0-9._-' '_').txt
  SEMENTARA=$HASIL.sementara
  ANAK=; NO=0; TOTAL=14; [ "$MODE" = lengkap ] && TOTAL=15
  umask 077   # file hasil hanya bisa dibaca pemiliknya
  if ! { : >"$SEMENTARA" && : >"$SEMENTARA.err"; } 2>/dev/null; then
    echo "${M}GAGAL: tidak bisa menulis ke ${HOME:-/root}${N}" >&2; return 1
  fi
  trap bersihkan INT TERM HUP

  spanduk
  [ "$(id -u)" = 0 ] || printf '  %sPERINGATAN: bukan root, sebagian data akan kosong%s\n\n' "$K" "$N"
  echo "===== INVENTARIS CVE v$VERSI | mode=$MODE | $(date -u +%Y-%m-%dT%H:%M:%SZ) =====" >>"$SEMENTARA"
  PAKET=$(semua_paket); PAKET_RC=$?

  langkah sistem         "Sistem, kernel, CPU"
  langkah kernelcare     "KernelCare"
  langkah patch_openvz   "ReadyKernel (OpenVZ 7)"
  langkah virtualizor    "Virtualizor"
  langkah virtualisasi   "Hypervisor, jaringan"
  langkah cloudlinux     "CloudLinux"
  langkah directadmin    "DirectAdmin"
  langkah bahasa         "PHP, Python, Node.js"
  langkah layanan        "Web, DB, mail, DNS"
  langkah dasar          "Komponen dasar"
  langkah port_terbuka   "Port terbuka"
  langkah paket          "Paket kunci"
  langkah paket_modul    "Paket modul"
  langkah patch_tertunda "Patch tertunda"
  [ "$MODE" = lengkap ] && langkah semua_paket_cetak "Semua paket"

  if [ -s "$SEMENTARA.err" ]; then
    { judul PESAN_ERROR; sort -u "$SEMENTARA.err" | head -40 | cut -c1-200; } >>"$SEMENTARA"
  fi
  printf '\n===== SELESAI =====\n' >>"$SEMENTARA"
  ringkasan
  trap - INT TERM HUP
  rm -f "$SEMENTARA.err"
  # Baris penutup hilang berarti file terpotong, misalnya karena disk penuh
  if [ "$(tail -n 1 "$SEMENTARA")" != "===== SELESAI =====" ] || ! mv -f "$SEMENTARA" "$HASIL"; then
    rm -f "$SEMENTARA"
    printf '\n  %sGAGAL menyimpan hasil, cek sisa disk di %s%s\n\n' "$M" "${HOME:-/root}" "$N" >&2; return 1
  fi
  printf '\n  %s%s Tersimpan:%s %s%s%s %s(%s KB, %s baris, %ss)%s\n\n' "$H" "$OK" "$N" "$T" "$HASIL" "$N" \
    "$A" "$(( ($(wc -c <"$HASIL") + 1023) / 1024 ))" "$(wc -l <"$HASIL")" "$SECONDS" "$N"
}

# Dibungkus fungsi + stdin ditutup supaya aman dijalankan lewat: wget -qO- URL | bash
utama "$@" </dev/null
