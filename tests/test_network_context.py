from ipaddress import ip_address
from unittest import TestCase
from unittest.mock import patch

from _shared_mirror import network_context as network, reachability


HOST="example.org"
OLD=("1.1.1.0/24",(13335,))
NEW=("8.8.8.0/24",(15169,))


class NetworkTests(TestCase):
    def test_ripe_prefix_must_cover_requested_address(self):
        payload={"status":"ok","status_code":200,"data":{"prefix":"1.1.1.0/24","asns":["13335","13335"]}}
        self.assertEqual(network.parse_response(payload,ip_address("1.1.1.1")),OLD)
        with self.assertRaises(ValueError):
            network.parse_response(payload,ip_address("8.8.8.8"))
        self.assertIsNone(network.lookup("127.0.0.1"))

    def test_only_complete_same_host_receipts_compare(self):
        old=network.observation(HOST,[OLD],"complete")
        new=network.observation(HOST,[NEW],"complete")
        parsed=network.previous(HOST,old)
        result=network.change(parsed,new)
        self.assertEqual([result["status"],result["added"],result["removed"],result["baseline_source"]],
                         ["changed",new["routes"],old["routes"],"caller_supplied"])
        newer={**old,"observed_utc":"2090-01-01T00:00:00Z"}
        self.assertEqual(network.change(network.previous(HOST,newer),new)["reason"],"baseline_newer_than_observation")
        self.assertEqual(network.change(parsed,old)["status"],"unchanged")
        self.assertEqual(network.change(parsed,{**new,"status":"partial"})["status"],"unknown")
        with self.assertRaises(ValueError):
            network.previous("other.example.org",old)

    def test_unauthorized_host_never_calls_provider(self):
        with patch.object(reachability.release_proof,"authorize_host",return_value={"status":"required"}), \
             patch.object(network,"lookup") as lookup:
            receipt=reachability.observe(HOST,"fixture")
        lookup.assert_not_called()
        self.assertEqual(receipt["network"]["status"],"not_observed")

    def test_unavailable_network_provider_keeps_reachability(self):
        attempt={"status":"reachable","reason":None,"stage":None,"tls":None,"http_status":200,"address_family":"ipv4"}
        with patch.object(reachability.release_proof,"authorize_host",return_value={"status":"verified"}), \
             patch.object(reachability,"_addresses",return_value=([("1.1.1.1","ipv4")],True,None)), \
             patch.object(reachability,"_attempt",return_value=attempt), patch.object(network,"lookup",return_value=None):
            receipt=reachability.observe(HOST,"fixture")
        self.assertEqual(receipt["status"],"reachable")
        self.assertEqual(receipt["network"]["status"],"unknown")
        self.assertEqual(receipt["network"]["reasons"],["provider_unavailable"])
