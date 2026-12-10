import json
import ssl
import time
import urllib.request
import urllib.error
from pathlib import Path

NAMESPACE = "runtime-lab"
ALLOWED_POD = "runtime-test"

BASE = (
    "https://kubernetes.default.svc"
    "/api/v1/namespaces/" + NAMESPACE
)

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")

SSL_CONTEXT = ssl.create_default_context(
    cafile=str(SA / "ca.crt")
)

QUARANTINE_LABEL = "security.runtime/quarantine"
OPT_IN_LABEL = "security.runtime/auto-response"
INCIDENT_ANNOTATION = "security.runtime/last-incident"

ALLOWED_TYPES = {
    "CONTAINER_ESCAPE_CONFIRMED",
    "ACTIVE_EXPLOITATION_CONFIRMED"
}


def log(message, **fields):
    print(json.dumps({
        "message": message,
        "timestamp": time.time(),
        **fields
    }), flush=True)


def api(path, method="GET", body=None):

    token = (SA / "token").read_text().strip()

    request = urllib.request.Request(
        BASE + path,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json-patch+json"
        },
        data=json.dumps(body).encode()
        if body is not None else None
    )

    with urllib.request.urlopen(
        request,
        context=SSL_CONTEXT,
        timeout=10
    ) as response:
        return json.load(response)


def process_incident(event):

    if event.get("type") not in ALLOWED_TYPES:
        return "IGNORED_EVENT_TYPE"

    if event.get("confirmed") is not True:
        return "UNCONFIRMED_INCIDENT"

    if event.get("namespace") != NAMESPACE:
        return "NAMESPACE_NOT_ALLOWED"

    if event.get("pod") != ALLOWED_POD:
        return "POD_NOT_ALLOWED"

    incident_id = event.get("incident_id")

    if not isinstance(incident_id, str) or not incident_id:
        return "MISSING_INCIDENT_ID"

    age = time.time() - float(event["timestamp"])

    if age < -30 or age > 300:
        return "EXPIRED_INCIDENT"

    pod = api("/pods/" + ALLOWED_POD)

    metadata = pod["metadata"]

    if metadata["uid"] != event.get("pod_uid"):
        return "POD_UID_MISMATCH"

    labels = metadata.get("labels") or {}
    annotations = metadata.get("annotations") or {}

    if labels.get(OPT_IN_LABEL) != "enabled":
        return "AUTO_RESPONSE_DISABLED"

    if annotations.get(INCIDENT_ANNOTATION) == incident_id:
        return "DUPLICATE_INCIDENT"

    labels[QUARANTINE_LABEL] = "enabled"
    annotations[INCIDENT_ANNOTATION] = incident_id

    patch = [
        {
            "op": "test",
            "path": "/metadata/uid",
            "value": metadata["uid"]
        },
        {
            "op": "test",
            "path": "/metadata/resourceVersion",
            "value": metadata["resourceVersion"]
        },
        {
            "op": "add",
            "path": "/metadata/labels",
            "value": labels
        },
        {
            "op": "add",
            "path": "/metadata/annotations",
            "value": annotations
        }
    ]

    api("/pods/" + ALLOWED_POD, "PATCH", patch)

    log(
        "POD_QUARANTINED",
        incident_id=incident_id,
        namespace=NAMESPACE,
        pod=ALLOWED_POD,
        pod_uid=metadata["uid"],
        simulated=event.get("simulated", False),
        incident_type=event["type"]
    )

    return "QUARANTINED"


def main():

    log("RESPONSE_CONTROLLER_STARTED")

    last_processed = None

    while True:

        try:
            config = api("/configmaps/runtime-incident")

            revision = config["metadata"]["resourceVersion"]

            if revision != last_processed:

                event = json.loads(
                    config["data"]["incident.json"]
                )

                result = process_incident(event)

                log(
                    "INCIDENT_PROCESSED",
                    result=result,
                    incident_id=event.get("incident_id")
                )

                last_processed = revision

        except urllib.error.HTTPError as error:

            if error.code != 404:
                log("API_ERROR", code=error.code)

        except Exception as error:

            log("PROCESSING_ERROR", error=str(error))

        time.sleep(3)


if __name__ == "__main__":
    main()
