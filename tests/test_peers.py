import hashlib
import http.client
import json
import smtplib
import socket
import ssl
import unittest

from lab.peers import POLICY_HOST, serve


class LocalPeersTests(unittest.TestCase):
    def setUp(self):
        self.peers = self.enterContext(serve())
        self.tls = ssl.create_default_context(cafile=self.peers["ca"])

    def https(self, method, path, body=None):
        connection = http.client.HTTPSConnection(POLICY_HOST, self.peers["https"], context=self.tls)
        connection._create_connection = lambda *args, **kw: socket.create_connection(
            ("127.0.0.1", self.peers["https"]), timeout=4)
        self.addCleanup(connection.close)
        connection.request(method, path, body=body)
        response = connection.getresponse()
        return response.status, response.read()

    def test_discover_and_fetch_over_verified_tls(self):
        status, response = self.https("GET", "/directory")
        self.assertEqual(status, 200)
        campus = json.loads(response)["campus.test"]
        self.assertEqual(campus["mx"][0], [10, "mx-a.campus.test"])
        status, policy = self.https("GET", campus["policy"])
        self.assertEqual(status, 200)
        self.assertIn(b"mode: enforce\n", policy)

    def test_independent_receipt_for_partial_smtp_envelope(self):
        host = "mx-a.campus.test"
        client = smtplib.SMTP(timeout=4)
        self.addCleanup(client.close)
        client.connect("127.0.0.1", self.peers["mx"][host])
        client._host = host
        client.ehlo()
        client.starttls(context=self.tls)
        client.ehlo()
        self.assertEqual(client.docmd("XID", "mail-1")[0], 250)
        self.assertEqual(client.mail("staff@school.test")[0], 250)
        self.assertEqual(client.rcpt("class-a@campus.test")[0], 250)
        self.assertEqual(client.rcpt("class-b@campus.test")[0], 450)
        self.assertEqual(client.rcpt("retired@campus.test")[0], 550)
        message = b"Subject: Lab\r\n\r\n.Example\r\n"
        with self.assertRaises(smtplib.SMTPServerDisconnected):
            client.data(message)
        status, response = self.https("GET", f"/receipt/{host}/mail-1")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(response), {
            "recipients": ["class-a@campus.test"], "digest": hashlib.sha256(message).hexdigest(),
            "state": "pending",
        })


if __name__ == "__main__":
    unittest.main()
