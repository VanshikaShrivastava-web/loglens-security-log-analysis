# Implementation contract

job {id,status,lines_processed,malformed_count}; parsed record {ip,time,method,target,status,bytes,user_agent}; CLF has no user-agent field.

Validate inputs, enforce resource ownership, use opaque identifiers, keep secrets out of logs, and define bounded timeouts and retries. Persist UTC timestamps and distinguish fixture observation time from processing time.
