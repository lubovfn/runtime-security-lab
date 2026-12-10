# Container Escape Correlation

## MITRE ATT&CK

T1611 - Escape to Host

## Data Source

Tetragon process_kprobe JSON events.

## Correlation Logic

The correlation identifies suspicious namespace operations
and evaluates the execution context, syscall result,
process identity and related runtime signals.

A single successful setns syscall does not confirm
a container escape.

## False Positive Management

- Host administrative operations
- Container runtime initialization
- CNI namespace operations
- CSI storage operations
- Access to the container's own namespace
- Failed system calls
- Duplicate runtime events

Raw events must be retained for investigation.

## Implementation Status

Correlation is provided as pseudocode.
No SIEM deployment is required.
Expected correlation results are documented separately
from actual Tetragon runtime events.
