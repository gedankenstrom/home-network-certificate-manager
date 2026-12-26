from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
from lan_network import select_ipv4


class LanNetworkTests(unittest.TestCase):
    def test_prefers_default_route_over_docker(self):
        interfaces = [
            {"ifname": "docker0", "addr_info": [{"family": "inet", "scope": "global", "local": "172.17.0.1"}]},
            {"ifname": "ens18", "addr_info": [{"family": "inet", "scope": "global", "local": "192.0.2.68"}]},
        ]
        routes = [{"dev": "docker0", "metric": 1}, {"dev": "ens18", "metric": 100}]
        self.assertEqual(select_ipv4(routes, interfaces), "192.0.2.68")

    def test_no_default_route_fails(self):
        with self.assertRaises(ValueError):
            select_ipv4([], [])
