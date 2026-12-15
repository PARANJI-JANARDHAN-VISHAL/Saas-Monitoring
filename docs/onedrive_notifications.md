# OneDrive change notifications

The optional Graph subscription wakes the existing delta collector. A notification
does not identify the actor or prove a file view or download. Delta polling stays
enabled as a recovery path for missed notifications.

## Enable on Render

After deploying the code, set these environment variables on the backend service:

```text
GRAPH_WEBHOOK_ENABLED=true
GRAPH_WEBHOOK_URL=https://saas-monitoring.onrender.com/api/graph/notifications
```

Keep the existing OneDrive OAuth connection and read scopes. The implementation
currently supports the connected delegated account. It requests a two-day
subscription and renews it when fewer than 12 hours remain. The callback uses
the existing JWT secret to derive an account-specific client state. Keep that
secret stable and private. No additional webhook secret is required.

The callback must be publicly reachable over HTTPS. Graph validates it during
subscription creation. Check System Health → Provider identity mappings for
subscription status and errors. If Graph rejects the resource or permissions,
review the existing delegated consent and Microsoft Graph response before
changing permissions. The periodic delta collector remains available.

## Identity verification

System Health lists recently observed provider actor IDs where the provider
supplied one. An administrator can select an observation, verify the matching
application user using trusted records, and attest the mapping. The account
namespace is part of the mapping. Missing actors and unverified mappings remain
unverified. Mapping changes apply to future events only.

## Memory observation

System Health reports current cgroup memory when the host exposes it and the
highest retained five-minute sample. Up to 288 samples are kept in MongoDB.
Sampling can miss brief spikes and cannot guarantee freedom from memory-limit
restarts. Review Render events alongside the samples.
