const periods = { today: 1, yesterday: 1, '7d': 7, '30d': 30 };
const zones = new Set(['left', 'right', 'top', 'bottom', 'carousel']);

function buildFilters(filters, params) {
  if (!filters || typeof filters !== 'object' || Array.isArray(filters)) throw new TypeError('Invalid filters');
  const clauses = [];
  function equal(key, column, valid, nullable = false) {
    if (!Object.hasOwn(filters, key)) return;
    const value = filters[key];
    if (nullable && value === null) {
      clauses.push(`${column} IS NULL`);
      return;
    }
    if (!valid(value)) throw new TypeError(`Invalid ${key}`);
    clauses.push(`${column} = $${params.push(value)}`);
  }
  const text = max => value => typeof value === 'string' && value.length > 0 &&
    [...value].length <= max && !value.includes('\0');
  equal('zone', 'zone', value => zones.has(value));
  equal('slot', 'slot_id', value => Number.isInteger(value) && value >= 1 && value <= 7);
  equal('city', 'city', text(96), true);
  equal('source', 'source_host', text(253), true);
  equal('host', 'host_sha256', value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value));
  return clauses.length ? 'WHERE ' + clauses.join(' AND ') : '';
}

// Limit in PostgreSQL, including the unknown (NULL) group if it ranks in the top 100.
function topGroups(column) {
  return `(SELECT json_agg(item) FROM (
    SELECT ${column} AS name, clicks AS count FROM grouped WHERE kind = '${column}'
    ORDER BY clicks DESC, ${column} ASC NULLS LAST LIMIT 100
  ) item)`;
}

function buildSeries(days, start, buckets) {
  const first = Date.parse(start + 'T00:00:00Z');
  return Array.from({ length: days === 1 ? 24 : days }, (_, i) => {
    const key = days === 1 ? String(i).padStart(2, '0') :
      new Date(first + i * 86400000).toISOString().slice(0, 10);
    return { key, count: buckets?.[key] ?? 0 };
  });
}

/** query(sql, params) returns rows. Only an explicit null selects unknown city/source. */
export async function getReport(query, range, filters = {}) {
  if (typeof range !== 'string' || !Object.hasOwn(periods, range)) throw new TypeError('Invalid range');
  const days = periods[range];
  const params = [days, range === 'yesterday' ? 1 : 0];
  const where = buildFilters(filters, params);

  // Derive both half-open windows from one database clock. Compare like-for-like
  // local times, leaving received_at untouched for the timestamp index.
  const [row] = await query(`
    WITH clock AS (
      SELECT statement_timestamp() AT TIME ZONE 'Asia/Shanghai' AS stamp
    ), calendar AS (
      SELECT stamp, stamp::date - $2::int - ($1::int - 1) AS first_day,
             stamp::date - $2::int AS last_day,
             greatest(stamp::date::timestamp, date_trunc('minute', stamp) - interval '29 minutes') AS minute_lo,
             CASE WHEN $2::int = 1 THEN stamp::date::timestamp ELSE stamp END AS cutoff
      FROM clock
    ), bounds AS (
      SELECT first_day::timestamp AT TIME ZONE 'Asia/Shanghai' AS lo,
             cutoff AT TIME ZONE 'Asia/Shanghai' AS hi,
             (first_day - $1::int)::timestamp AT TIME ZONE 'Asia/Shanghai' AS prev_lo,
             (cutoff - $1::int * interval '1 day') AT TIME ZONE 'Asia/Shanghai' AS prev_hi
      FROM calendar
    ), filtered AS NOT MATERIALIZED (
      SELECT event_id, received_at, zone, slot_id, city, source_host, host_sha256
      FROM public.ad_click_events ${where}
    ), active AS NOT MATERIALIZED (
      SELECT *, date_trunc('${days === 1 ? 'hour' : 'day'}',
                           received_at AT TIME ZONE 'Asia/Shanghai') AS bucket
      FROM filtered WHERE received_at >= (SELECT lo FROM bounds) AND received_at < (SELECT hi FROM bounds)
    ), minute_counts AS (
      SELECT date_trunc('minute', received_at AT TIME ZONE 'Asia/Shanghai') AS mark, count(*) AS clicks
      FROM active
      WHERE received_at >= (SELECT minute_lo AT TIME ZONE 'Asia/Shanghai' FROM calendar)
      GROUP BY 1
    ), grouped AS (
      SELECT CASE WHEN grouping(bucket) = 0 THEN 'series'
                  WHEN grouping(slot_id) = 0 THEN 'slot'
                  WHEN grouping(city) = 0 THEN 'city'
                  WHEN grouping(source_host) = 0 THEN 'source_host'
                  WHEN grouping(host_sha256) = 0 THEN 'host_sha256'
                  ELSE 'total' END AS kind,
             bucket, zone, slot_id, city, source_host, host_sha256, count(*) AS clicks
      FROM active
      GROUP BY GROUPING SETS ((), (bucket), (zone, slot_id), (city), (source_host), (host_sha256))
    )
    SELECT (SELECT to_char(first_day, 'YYYY-MM-DD') FROM calendar) AS start_day,
           (SELECT to_char(last_day, 'YYYY-MM-DD') FROM calendar) AS end_day,
           (SELECT to_char(stamp, 'YYYY-MM-DD"T"HH24:MI:SS.MS"+08:00"') FROM calendar) AS as_of,
           max(clicks) FILTER (WHERE kind = 'total') AS total,
           (SELECT count(*) FROM filtered WHERE received_at >= (SELECT prev_lo FROM bounds)
                                              AND received_at < (SELECT prev_hi FROM bounds)) AS previous,
           count(city) AS city_count, count(source_host) AS source_count, count(slot_id) AS slot_count,
           json_object_agg(to_char(bucket, '${days === 1 ? 'HH24' : 'YYYY-MM-DD'}'), clicks)
             FILTER (WHERE kind = 'series') AS buckets,
           CASE WHEN $1::int = 1 AND $2::int = 0 THEN (
             SELECT json_agg(json_build_object('key', to_char(mark, 'HH24:MI'),
                                               'count', coalesce(clicks, 0)) ORDER BY mark)
             FROM calendar CROSS JOIN LATERAL generate_series(
               minute_lo, date_trunc('minute', stamp), interval '1 minute'
             ) AS bins(mark) LEFT JOIN minute_counts USING (mark)
           ) END AS minutes,
           json_agg(json_build_object('zone', zone, 'slot', slot_id, 'count', clicks)
                    ORDER BY clicks DESC, zone, slot_id) FILTER (WHERE kind = 'slot') AS slots,
           ${topGroups('city')} AS cities,
           ${topGroups('source_host')} AS sources,
           ${topGroups('host_sha256')} AS hosts,
           (SELECT json_agg(item) FROM (
              SELECT to_char(received_at AT TIME ZONE 'Asia/Shanghai',
                             'YYYY-MM-DD"T"HH24:MI:SS.MS"+08:00"') AS time,
                     zone, slot_id AS slot, city, source_host AS source, host_sha256 AS host
              FROM active ORDER BY received_at DESC, event_id DESC LIMIT 50
           ) item) AS recent
    FROM grouped`, params);

  // PostgreSQL clients can expose bigint as a decimal string.
  return {
    range, start: row.start_day, end: row.end_day, asOf: row.as_of,
    total: Number(row.total), previous: Number(row.previous),
    cityCount: Number(row.city_count), sourceCount: Number(row.source_count), slotCount: Number(row.slot_count),
    series: buildSeries(days, row.start_day, row.buckets), minutes: row.minutes ?? [], slots: row.slots ?? [],
    cities: row.cities ?? [], sources: row.sources ?? [], hosts: row.hosts ?? [], recent: row.recent ?? []
  };
}
