import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLASSIFIER = ROOT / "correlation/analyze-events.py"


def make_event(policy, result=None, path=None, host=False):

    process = {
        "binary": "/usr/bin/python3",
        "uid": 10001,
        "exec_id": "synthetic-test-process"
    }

    if not host:
        process["pod"] = {
            "namespace": "runtime-lab",
            "name": "runtime-test",
            "container": {
                "id": "containerd://synthetic-test"
            }
        }

    kprobe = {
        "process": process,
        "policy_name": policy,
        "args": []
    }

    if result is not None:
        kprobe["return"] = {"int_arg": result}

    if path:
        kprobe["args"].append({
            "file_arg": {"path": path}
        })

    return {
        "node_name": "test-node",
        "process_kprobe": kprobe
    }


def classify(event):

    result = subprocess.run(
        [sys.executable, str(CLASSIFIER)],
        input=json.dumps(event) + "\n",
        capture_output=True,
        text=True,
        check=True
    )

    return json.loads(result.stdout)


class CorrelationTests(unittest.TestCase):

    def test_host_activity(self):

        event = make_event(
            "ce-001-namespace-access",
            result=-9,
            host=True
        )

        result = classify(event)

        self.assertEqual(
            result["classification"],
            "HOST_OR_UNKNOWN_CONTEXT"
        )

        self.assertFalse(result["alert"])

    def test_failed_namespace_operation(self):

        event = make_event(
            "ce-001-namespace-access",
            result=-1
        )

        result = classify(event)

        self.assertEqual(
            result["classification"],
            "FAILED_NAMESPACE_OPERATION"
        )

        self.assertEqual(result["severity"], "LOW")

    def test_successful_namespace_operation(self):

        event = make_event(
            "ce-001-namespace-access",
            result=0
        )

        result = classify(event)

        self.assertEqual(
            result["severity"],
            "MEDIUM"
        )

        self.assertFalse(
            result["container_escape_confirmed"]
        )

    def test_oom_false_positive(self):

        event = make_event(
            "ce-005-namespace-file-access",
            path="/proc/11939/oom_score_adj"
        )

        result = classify(event)

        self.assertEqual(
            result["classification"],
            "OOM_CONFIGURATION_TELEMETRY"
        )

        self.assertFalse(result["alert"])

    def test_process_status_false_positive(self):

        event = make_event(
            "ce-005-namespace-file-access",
            path="/proc/13/status"
        )

        result = classify(event)

        self.assertEqual(
            result["classification"],
            "PROCESS_STATUS_TELEMETRY"
        )

        self.assertFalse(result["alert"])

    def test_missing_return_code(self):

        event = make_event(
            "ce-001-namespace-access"
        )

        result = classify(event)

        self.assertEqual(
            result["classification"],
            "UNKNOWN_OPERATION_RESULT"
        )

    def test_namespace_file_access(self):

        event = make_event(
            "ce-005-namespace-file-access",
            path="/proc/13/ns/mnt"
        )

        result = classify(event)

        self.assertEqual(
            result["classification"],
            "NAMESPACE_FILE_ACCESS"
        )

        self.assertFalse(
            result["container_escape_confirmed"]
        )


if __name__ == "__main__":
    unittest.main()
