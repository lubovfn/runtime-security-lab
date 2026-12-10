#!/usr/bin/env python3

import json
import sys
import re
from collections import Counter

statistics = Counter()


def classify(event):

    kprobe = event.get("process_kprobe")

    if not kprobe:
        return None

    process = kprobe.get("process", {})
    pod = process.get("pod") or {}
    container = pod.get("container") or {}

    policy = kprobe.get("policy_name", "")
    result = (kprobe.get("return") or {}).get("int_arg")

    paths = [
        arg.get("file_arg", {}).get("path", "")
        for arg in kprobe.get("args", [])
    ]

    severity = "INFO"
    classification = "REQUIRES_ENRICHMENT"
    alert = False

    if not pod:
        classification = "HOST_OR_UNKNOWN_CONTEXT"

    elif policy == "ce-005-namespace-file-access":

        if any(
            re.fullmatch(r"/proc/\d+/oom_score_adj", p)
            for p in paths
        ):
            classification = "OOM_CONFIGURATION_TELEMETRY"

        elif any(
            re.fullmatch(r"/proc/\d+/status", p)
            for p in paths
        ):
            classification = "PROCESS_STATUS_TELEMETRY"

        elif any("/ns/" in p for p in paths):
            classification = "NAMESPACE_FILE_ACCESS"
            severity = "LOW"

        else:
            classification = "OTHER_FILE_ACTIVITY"

    elif policy == "ce-004-runtime-socket":

        sockets = [
            arg["sockaddrun_arg"]
            for arg in kprobe.get("args", [])
            if "sockaddrun_arg" in arg
        ]

        runtime_sockets = {
            "/run/containerd/containerd.sock",
            "/run/k3s/containerd/containerd.sock",
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/var/run/crio/crio.sock"
        }

        if not sockets:
            classification = "MISSING_SOCKET_METADATA"

        elif not any(
            s.get("family") == "AF_UNIX"
            for s in sockets
        ):
            classification = "NON_UNIX_SOCKET_ACTIVITY"

        elif any(
            s.get("family") == "AF_UNIX"
            and s.get("path") in runtime_sockets
            for s in sockets
        ):
            classification = "RUNTIME_SOCKET_ACCESS_CANDIDATE"
            severity = "MEDIUM"

        else:
            classification = "APPLICATION_UNIX_SOCKET"

    elif policy == "ce-001-namespace-access":

        if result is None:
            classification = "UNKNOWN_OPERATION_RESULT"
            severity = "LOW"

        elif result < 0:
            classification = "FAILED_NAMESPACE_OPERATION"
            severity = "LOW"

        elif result == 0:
            classification = "SUCCESSFUL_NAMESPACE_OPERATION"
            severity = "MEDIUM"

    else:
        classification = "ADDITIONAL_SIGNAL_REVIEW"
        severity = "LOW"

    return {
        "rule_id": "CORR-T1611-001",
        "mitre_attack": "T1611",
        "timestamp": event.get("time"),
        "node": event.get("node_name"),
        "policy": policy,
        "namespace": pod.get("namespace"),
        "pod": pod.get("name"),
        "container_id": container.get("id"),
        "process": process.get("binary"),
        "uid": process.get("uid"),
        "paths": paths,
        "return_code": result,
        "classification": classification,
        "severity": severity,
        "alert": alert,
        "container_escape_confirmed": False
    }


for line in sys.stdin:

    try:
        event = json.loads(line)

        result = classify(event)

        if result:
            statistics[result["classification"]] += 1
            print(json.dumps(result))

    except (json.JSONDecodeError, TypeError):
        statistics["INVALID_EVENT"] += 1


print("\nClassification statistics:", file=sys.stderr)

for name, count in statistics.most_common():
    print(f"{name}: {count}", file=sys.stderr)
