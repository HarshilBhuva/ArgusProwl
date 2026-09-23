# Current Debug State

## Issues
1. **Vector Config Error:** `unknown field batch in sinks.console`. The `sinks.console` doesn't accept `batch` or `request` fields which were left at the bottom of `vector.toml`.
2. **ClickHouse Table Missing:** `raw_zeek_ssl` table seems to have been dropped or the `argusprowl` database isn't selected by default for some reason when querying via `default.raw_zeek_ssl`. The init script creates `argusprowl.raw_zeek_ssl`.
3. **Docker Permissions:** Trying to interact with Docker requires `sudo` because the `arch` user doesn't have permissions to `/var/run/docker.sock` without a re-login (group `docker` is apparently missing or not active in the current session).

## Next Steps After Re-login
1. Remove `batch` and `request` options from `vector.toml` (or move them under a clickhouse sink instead of console sink).
2. Start the Vector container again.
3. Check if ClickHouse `argusprowl.raw_zeek_ssl` exists. If not, re-run the init script.
4. Verify if timestamp conversion is working (once the sink issues are resolved).
