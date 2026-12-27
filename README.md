![Surfshark Config Extractor: every .ovpn file, in one command](assets/banner.svg)

This script generates **every Surfshark OpenVPN file at once**, over UDP and TCP, ready for a router, a NAS, Docker or any OpenVPN client.

## Quick start

Python 3.9 or later, nothing to install.

```
git clone https://github.com/ezbg/surfshark-config-extractor
cd surfshark-config-extractor
python surfshark_extract.py
```

```
368 files in configs
```

You get files like `configs/udp/France_Paris_fr-par.ovpn`. Use `--out` to pick another folder.

## Connect

Import a file into OpenVPN, then enter your **manual configuration** username and password, not your account login. Find them on [my.surfshark.com](https://my.surfshark.com), in the manual setup section for OpenVPN.

## Good to know

* The script never asks for your credentials and sends nothing.
* Start with UDP, it is faster. Use TCP on networks that block UDP.
* The server list comes from a community project, so a server can be out of date. Empty `configs` and run the script again to refresh.

## Other VPNs

Same tool for [ExpressVPN](https://github.com/ezbg/expressvpn-config-extractor) and [CyberGhost](https://github.com/ezbg/cyberghost-config-extractor).

## Tests

`python -m unittest`

## Credits

Servers and shared certificates come from [gluetun](https://github.com/qdm12/gluetun) (MIT), read on every run. Unofficial project, not affiliated with Surfshark. An active subscription is required.

If it saved you some clicking, a star helps others find it.
