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

## FP-004: Runtime Enforcement False Positive

### Observation

The CE-006 setns enforcement policy interfered
with legitimate runc namespace operations during
kubectl exec.

### Impact

Container administrative access was disrupted.

### Root Cause

The enforcement policy did not sufficiently
distinguish workload activity from legitimate
container runtime operations.

### Corrective Action

- Switch CE-006 to monitor mode.
- Preserve existing runtime telemetry.
- Validate process identity and lifecycle context.
- Use pod network quarantine for incident containment.
- Perform regression testing before enabling enforcement.

### Lesson Learned

Runtime enforcement policies must be validated in
monitor mode before active blocking is enabled.
