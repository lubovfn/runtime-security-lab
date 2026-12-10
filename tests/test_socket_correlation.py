import unittest

from test_correlation import make_event, classify


def socket_event(family=None, path=None, host=False):

    event = make_event(
        "ce-004-runtime-socket",
        host=host
    )

    if family:
        event["process_kprobe"]["args"] = [{
            "sockaddrun_arg": {
                "family": family,
                "path": path
            }
        }]

    return event


class SocketCorrelationTests(unittest.TestCase):

    def test_ipv4_connection(self):

        event = socket_event("AF_INET", "invalid-path")
        result = classify(event)

        self.assertEqual(
            result["classification"],
            "NON_UNIX_SOCKET_ACTIVITY"
        )
        self.assertFalse(result["alert"])

    def test_ipv6_connection(self):

        result = classify(socket_event("AF_INET6", ""))

        self.assertEqual(
            result["classification"],
            "NON_UNIX_SOCKET_ACTIVITY"
        )
        self.assertFalse(result["alert"])

    def test_application_socket(self):

        result = classify(
            socket_event("AF_UNIX", "/tmp/app.sock")
        )

        self.assertEqual(
            result["classification"],
            "APPLICATION_UNIX_SOCKET"
        )
        self.assertFalse(result["alert"])

    def test_runtime_socket_candidate(self):

        result = classify(socket_event(
            "AF_UNIX",
            "/run/k3s/containerd/containerd.sock"
        ))

        self.assertEqual(
            result["classification"],
            "RUNTIME_SOCKET_ACCESS_CANDIDATE"
        )
        self.assertEqual(result["severity"], "MEDIUM")
        self.assertFalse(
            result["container_escape_confirmed"]
        )

    def test_missing_socket_metadata(self):

        result = classify(socket_event())

        self.assertEqual(
            result["classification"],
            "MISSING_SOCKET_METADATA"
        )
        self.assertFalse(result["alert"])


if __name__ == "__main__":
    unittest.main()
