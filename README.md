# Honeypot Lab — T-Pot + Özel Elasticsearch Paneli

İzole sanal ağda honeypot kurulumu, saldırı simülasyonu ve kendi web panelimizle gözlem.

## Mimari
- Honeypot: Ubuntu 24.04 + T-Pot  →  10.10.10.10
- Saldırgan: Kali Linux           →  10.10.10.20
- İzole ağ: VirtualBox Internal Network (labnet)

## Bileşenler
- T-Pot honeypot'ları: Cowrie (22/23), SNARE/Tanner (80), h0neytr4p (443),
  RDP (3389), Mailoney (25), CiscoASA (8443), Wordpot (8080), Dionaea, ...
- Suricata (IDS), p0f (parmak izi), Honeytrap
- Elasticsearch + Logstash (veri boru hattı)
- panel.py — kendi Elasticsearch panelimiz (port 8888): honeypot bazında
  filtreli çipler, grafikler ve detaylı olay tablosu
- login_honeypot.py — sahte "Yönetim Paneli" giriş honeypot'u (port 8081);
  girilen kullanıcı/parolayı ES'e yazar

## Çalıştırma
python3 panel.py            # http://<honeypot-ip>:8888
python3 login_honeypot.py   # http://<honeypot-ip>:8081

## Saldırı örnekleri (Kali'den)
nikto -h http://10.10.10.10
hydra -l root -P rockyou.txt ssh://10.10.10.10 -t 4 -f
xfreerdp /v:10.10.10.10 /u:admin /p:x +auth-only

Not: Tüm testler yalnızca izole laboratuvarda yapılmalıdır.
