"""Generate every Surfshark .ovpn file at once, without logging in to their website.

python surfshark_extract.py
"""
import argparse
import json
import re
import sys
import textwrap
import urllib.request
from pathlib import Path

RAW = "https://raw.githubusercontent.com/qdm12"
SERVERS = RAW + "/gluetun-servers/main/pkg/servers/surfshark.json"
# Certificates are read at the source: they can change, and keys do not belong in this repo.
SETTINGS = RAW + "/gluetun/master/internal/provider/surfshark/openvpnconf.go"
TEMPLATE = """client
dev tun
proto {proto}
remote {host} {port}
resolv-retry infinite
nobind
persist-tun
auth-user-pass
remote-cert-tls server
data-ciphers AES-256-GCM:AES-256-CBC
data-ciphers-fallback AES-256-CBC
auth SHA512
key-direction 1
reneg-sec 0
ping 15
ping-restart 60
mssfix 1450
verb 3
{secrets}
"""
PORTS = {"udp": 1194, "tcp": 1443}


def fetch(url):
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read().decode()


def block(tag, label, *bodies, width=64):
    pems = [f"-----BEGIN {label}-----\n{textwrap.fill(b, width)}\n-----END {label}-----" for b in bodies]
    return "\n".join([f"<{tag}>", *pems, f"</{tag}>"])


def shared_secrets(source):
    """Extract the certificates shared by all Surfshark customers from gluetun's code."""
    cas = re.search(r"CAs:\s*\[\]string\{(.*?)\}", source, re.S)
    fields = {n: re.search(rf'\b{n}:\s*"([^"]+)"', source) for n in ("TLSAuth",)}
    if not cas or not all(fields.values()):
        raise ValueError("certificates not found, gluetun changed its format")
    return "\n".join([
        block("ca", "CERTIFICATE", *re.findall(r'"([^"]+)"', cas[1])),
        block("tls-auth", "OpenVPN Static key V1", fields["TLSAuth"][1], width=32),
    ])


def file_name(server):
    label = " ".join(filter(None, [server["country"], server.get("city"), server["hostname"].split(".")[0]]))
    return re.sub(r"[^\w-]+", "_", label) + ".ovpn"


def generate(servers, secrets, out):
    configs = [(s, p) for s in servers if s["vpn"] == "openvpn" for p in PORTS if s.get(p)]
    if not configs:
        raise ValueError("no server found, gluetun changed its format")
    for server, _ in configs:
        if not re.fullmatch(r"[a-z0-9.-]+", server["hostname"]):
            raise ValueError(f"suspicious server name: {server['hostname']!r}")
    for server, proto in configs:
        path = out / proto / file_name(server)
        path.parent.mkdir(parents=True, exist_ok=True)
        text = TEMPLATE.format(proto=proto, host=server["hostname"], port=PORTS[proto], secrets=secrets)
        if proto == "udp":
            text += "explicit-exit-notify\n"
        path.write_text(text, encoding="utf-8", newline="\n")
    return len(configs)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=Path("configs"), help="output folder (default: configs)")
    args = parser.parse_args()
    count = generate(json.loads(fetch(SERVERS))["servers"], shared_secrets(fetch(SETTINGS)), args.out)
    print(f"{count} files in {args.out}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"Error: {error}")
