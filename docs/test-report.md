# Runtime Security Test Report

## Environment

- Ubuntu Server
- K3s Kubernetes
- Tetragon eBPF Runtime Security
- Flux CD
- GitHub
- Detection-only mode

## Confirmed Results

- Five TracingPolicies successfully loaded.
- Runtime policies deployed through GitOps.
- Real setns kernel event captured.
- Failed host namespace operation detected.
- Kubernetes workload attribution confirmed.
- Container image digest available in telemetry.
- Container process and parent process identified.
- Legitimate runtime OOM configuration captured.
- Normal container process status access captured.

## False Positive Analysis

Legitimate runc activity and normal process status
access must not be classified as container escape
based solely on UID or Kubernetes metadata.

## Limitations

- No actual container escape was performed.
- Mount and pivot_root detection require further testing.
- Runtime socket argument coverage requires validation.
- Namespace file detection requires post-tuning validation.
- Multi-signal correlation is provided as pseudocode.
- Local event classifier is a demonstration prototype.

## Security Controls

- No privileged test containers.
- No additional Linux capabilities.
- Seccomp RuntimeDefault enabled.
- No automatic enforcement.
