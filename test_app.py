import unittest
from app import app


class SecurityAPITest(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()

    def test_isolate_device(self):
        response = self.client.post(
            "/api/isolate",
            json={
                "target_ip": "192.168.1.105",
                "target_mac": "AA:BB:CC:DD:EE:FF",
                "trust_score": 20,
                "reason": "ARP_SPOOF detected"
            }
        )

        self.assertEqual(response.status_code, 200)

        data = response.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["target_ip"], "192.168.1.105")

    def test_restore_device(self):
        response = self.client.post(
            "/api/restore",
            json={
                "target_ip": "192.168.1.105",
                "trust_score": 35
            }
        )

        self.assertEqual(response.status_code, 200)

        data = response.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["target_ip"], "192.168.1.105")

    def test_isolate_without_ip(self):
        response = self.client.post(
            "/api/isolate",
            json={
                "trust_score": 20
            }
        )

        self.assertEqual(response.status_code, 400)

        data = response.get_json()
        self.assertEqual(data["status"], "error")


if __name__ == "__main__":
    unittest.main()