# NETSCAN (`nt`) v2.1

CLI network scanner for LAN discovery, historical diffing, live SOC monitoring, SYN/TLS probing, IPv6 NDP, and security auditing.

> Authorized networks only.

## Install
```bash
git clone https://github.com/L0ry-BR/netscan.git
cd netscan
python3 -m venv .venv
.venv/bin/pip install -U pip
.venv/bin/pip install -e .
```

## Usage
```bash
sudo nt scan
sudo nt --profile home diff
sudo nt tag aa:bb:cc:dd:ee:ff "TV"
sudo nt watch 10
sudo nt ports 192.168.1.1 --syn --os
sudo nt audit
sudo nt ping 1.1.1.1
sudo nt ndp
sudo nt info
sudo nt whois 1.1.1.1
```
