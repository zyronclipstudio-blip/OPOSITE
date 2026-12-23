# Durable job worker deployment notes

The durable job queue is deliberately feature-gated. Do not enable it until
all prerequisites below have been verified in a disposable/staging Supabase
project and a separate Railway worker service.

## Worker service

Create a separate private Railway service from the same repository and repair
branch. Use the existing backend image/build configuration, but override the
start command to:

```sh
python -m backend.job_worker
```

Provide these service variables through Railway's secret manager:

- `SUPABASE_URL`: the staging Supabase project URL during validation.
- `SUPABASE_SERVICE_ROLE_KEY`: the staging project's service-role key.
- `OPOSITE_JOB_WORKER_ID`: optional stable worker label. If omitted, the
  process generates a unique label.

Never put service-role keys in Git, frontend variables, logs, or browser code.
The worker must remain private and must not be exposed as a public HTTP service.

## Backend feature flag

Keep `OPOSITE_DURABLE_JOBS_ENABLED` unset or set to `false` until:

1. The migration `202612210001_durable_operator_jobs.sql` is applied to staging.
2. The worker service starts successfully and can claim/finish a staging test job.
3. Session isolation, active-scan authorization, worker leases, and failure
   handling tests pass.
4. The frontend has been updated to submit jobs and poll their status.

Only then set `OPOSITE_DURABLE_JOBS_ENABLED=true` on the backend service.
Do not set it on production until the same checks have passed there.

## Current limitations

- The worker polls and executes one job at a time per process.
- A worker heartbeat extends its lease and detects cancellation requests.
- A running tool currently cannot be forcibly terminated by the job worker.
  Cancellation during execution is recorded and the final job state becomes
  cancelled, but the underlying tool may finish first. Do not describe this
  as immediate cancellation.
- Expired leases are not automatically re-queued. Blindly retrying scans can
  duplicate actions if the old process is still running. Recovery policy must
  be implemented and tested before enabling automatic retries.
- Uploaded workspaces are not supported by the durable queue yet. The existing
  synchronous upload workflow remains available.
- The frontend still uses the existing synchronous `/api/run` route. Do not
  enable the queue flag for users until the frontend polling flow is ready.
