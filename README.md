# 🍯 Honeypot Lab — T-Pot + Özel Elasticsearch Paneli

![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![T-Pot](https://img.shields.io/badge/T--Pot-24.04-ec4899)
![Elasticsearch](https://img.shields.io/badge/Elasticsearch-veri-005571?logo=elasticsearch&logoColor=white)
![Kali](https://img.shields.io/badge/Kali-saldırgan-557C94?logo=kalilinux&logoColor=white)
![Kullanım](https://img.shields.io/badge/kullanım-yalnızca%20lab-red)
![Son commit](https://img.shields.io/github/last-commit/bugraozkaya/honeypot-lab)

> İzole bir sanal ağda kurulan honeypot laboratuvarı: saldırganları tuzağa çeker, saldırıları kaydeder ve **kendi tasarladığımız Elasticsearch web panelinden** honeypot bazında gerçek zamanlı gösterir.

---

## 📌 Hakkında

Bu proje, gerçek sistemlere zarar vermeden saldırgan davranışlarını gözlemlemek için kurulmuş bir siber güvenlik laboratuvarıdır. T-Pot honeypot platformu izole bir VirtualBox ağında çalışır; ayrı bir Kali Linux makinesinden kontrollü saldırılar yapılır; olaylar Logstash aracılığıyla Elasticsearch'e akar ve hazır Kibana arayüzü yerine **sıfırdan yazdığımız hafif bir Python paneli** ile incelenir.

Proje kademeli geliştirildi: önce hafif (ELK'siz) web honeypot, ardından ek honeypot'lar, son olarak tam Elasticsearch beslemesi ve honeypot bazında filtrelenebilir özel panel.

---

## ✨ Özellikler

- 🎯 **20+ honeypot** (SSH, web, RDP, SMTP, veritabanı, ICS/IoT...) tek makinede
- 🔒 **İzole ağ** — saldırılar dışarı çıkmaz, honeypot gerçek internete açık değildir
- 📊 **Özel web paneli** — honeypot bazında filtreli çipler, canlı grafikler (saldıran IP / hedef port / ülke) ve her honeypot'a özel **Detay** sütunu (web isteği + XSS/SQLi etiketi, denenen komut, kullanıcı/parola)
- 🕵️ **Sahte login honeypot'u** — sahte bir "Yönetim Paneli"ne girilen kullanıcı/parolayı anında panelde yakalar
- 🔍 **Suricata (IDS)** + **p0f (pasif parmak izi)** ile ağ katmanı tespiti
- 🧪 **CyberChef** ile yakalanan payload'ları çözme

---

## 🗺️ Mimari

```
[ HOST 16 GB ]
 ├─ VM1 "tpot"      Ubuntu 24.04 + T-Pot   → 10.10.10.10   (honeypot / hedef)
 │     NIC1: NAT (internet, kurulum)  ·  NIC2: labnet (izole)
 │
 └─ VM2 "attacker"  Kali Linux             → 10.10.10.20   (saldırgan)
       NIC: labnet (izole)
```

| Bileşen | Değer |
|---|---|
| Honeypot (hedef) | Ubuntu 24.04 + T-Pot · `10.10.10.10` |
| Saldırgan | Kali Linux · `10.10.10.20` |
| İzole ağ | VirtualBox Internal Network `labnet` (10.10.10.0/24) |

---

## 🧰 Kullanılan Teknolojiler

`T-Pot` · `Docker` · `Elasticsearch` · `Logstash` · `Suricata` · `Cowrie` · `Python (http.server)` · `Chart.js` · `Kali Linux` · `VirtualBox`

---

## 🧩 Bileşenler

| Honeypot | Port | Taklit ettiği |
|---|---|---|
| SNARE / Tanner | 80 | Zafiyetli web sitesi |
| h0neytr4p | 443 | TLS'li web sunucusu |
| Wordpot | 8080 | WordPress |
| Cowrie | 22, 23 | SSH / Telnet (sahte kabuk) |
| RDPHoneypot | 3389 | Windows Uzak Masaüstü |
| Mailoney | 25, 587 | SMTP / e-posta |
| CiscoASA | 8443 | Cisco ASA firewall (CVE-2018-0101) |
| Dionaea, Conpot, Medpot, ... | çeşitli | FTP / SMB / DB / ICS / IoT |

Ek: **Suricata** (IDS), **p0f** (parmak izi), **Honeytrap** (sahipsiz portlar), **CyberChef** (analiz, :8000), **FakeLogin** (sahte giriş, :8081).

---

## 🚀 Çalıştırma

```bash
python3 panel.py            # http://<honeypot-ip>:8888   (Elasticsearch paneli)
python3 login_honeypot.py   # http://<honeypot-ip>:8081   (sahte login honeypot)
```

Panel ve sahte login honeypot'u systemd servisi olarak kalıcı çalıştırılabilir (bkz. `docs/`).

---

## 🖼️ Ekran Görüntüleri

<!-- screenshots/ klasörüne görsel ekleyip aşağıdaki satırları aç -->
<!-- ![Panel](screenshots/panel.png) -->
<!-- ![Sahte login](screenshots/fakelogin.png) -->

*(Panel ve sahte login ekran görüntüleri buraya eklenecek.)*

---

## ⚔️ Saldırı Örnekleri (Kali'den)

```bash
sudo nmcli con up labnet                                                  # izole ağ

nikto -h http://10.10.10.10                                               # web (Tanner)
hydra -l root -P rockyou.txt ssh://10.10.10.10 -t 4 -f                     # SSH (Cowrie)
xfreerdp /v:10.10.10.10 /u:admin /p:x +auth-only                           # RDP
swaks --to a@b.com --from x@evil.com --server 10.10.10.10 --body test      # SMTP (Mailoney)
curl -ik https://10.10.10.10:8443/                                         # CiscoASA
nmap -sV -T4 10.10.10.10                                                    # genel tarama (Suricata + p0f)
```

---

## 🎬 Demo: Sahte Login (en çarpıcı)

1. **Aşama 1 — IDS bağlantıyı görür:** `nmap -sV -p8081 10.10.10.10` → panelde **Suricata** olayı.
2. **Aşama 2 — Honeypot parolayı yakalar:** tarayıcıda `http://10.10.10.10:8081` → kullanıcı/parola gir → panelde **FakeLogin** çipi → Detay: `user=... pass=...`.

> Suricata sadece bağlantıyı görür; asıl değerli veriyi (denenen parolayı) tuzak honeypot yakalar.

---

## 📁 Dosyalar

| Dosya | İçerik |
|---|---|
| `panel.py` | Elasticsearch honeypot paneli (port 8888) |
| `login_honeypot.py` | Sahte login honeypot'u (port 8081) |
| `docker-compose-web.yml` | ELK'siz hafif web-honeypot compose (referans) |
| `docs/` | Proje planı, izleme/saldırı komutları, demo rehberi (Word) |

---

## ⚠️ Uyarı

Tüm saldırı testleri **yalnızca** izole laboratuvarda ve kendi sistemlerine karşı yapılmalıdır. İzinsiz gerçek sistemlere yönelik kullanım yasa dışıdır.

---

### 🔗 Kaynaklar
- [T-Pot](https://github.com/telekom-security/tpotce)
- [Kali Linux Tools](https://www.kali.org/tools/)
- [CyberChef](https://github.com/gchq/CyberChef)
