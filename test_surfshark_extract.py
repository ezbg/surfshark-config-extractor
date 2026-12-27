import tempfile
import unittest
from pathlib import Path

import surfshark_extract as s

SOURCE = 'CAs: []string{\n"AAAA",\n},\nTLSAuth: "' + "ab" * 32 + '",'
SERVER = {"vpn": "openvpn", "udp": True, "tcp": True, "country": "France", "city": "Paris", "hostname": "fr-par.example.com"}


class Tests(unittest.TestCase):
    def test_secrets(self):
        text = s.shared_secrets(SOURCE)
        self.assertEqual(text.count("BEGIN CERTIFICATE"), 1)
        self.assertIn("ab" * 16 + "\n" + "ab" * 16, text)
        with self.assertRaises(ValueError):
            s.shared_secrets(SOURCE.replace("TLSAuth", "Other"))

    def test_generate(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(s.generate([SERVER, SERVER | {"vpn": "wireguard"}], "SECRETS", out), 2)
            udp, tcp = ((out / p / "France_Paris_fr-par.ovpn").read_text(encoding="utf-8") for p in ("udp", "tcp"))
            self.assertIn("remote fr-par.example.com 1194\n", udp)
            self.assertIn("proto tcp\nremote fr-par.example.com 1443\n", tcp)
            self.assertIn("explicit-exit-notify", udp)
            self.assertNotIn("explicit-exit-notify", tcp)
            for bad in ([SERVER | {"hostname": "x 1\nup evil"}], []):
                with self.assertRaises(ValueError):
                    s.generate(bad, "", out)


if __name__ == "__main__":
    unittest.main()
