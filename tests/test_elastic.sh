#!/bin/bash
# The filter's ECS and GELF events in the real Elastic stack: Elasticsearch (security and HTTPS on, as installed),
# Logstash with the project's setup (webui/elastic/logstash.conf) and Kibana with the project's dashboard
# (webui/elastic/kibana-dashboard.ndjson). Needs Docker; run by the CI's elastic workflow.
# Usage: tests/test_elastic.sh OUT_DIR   (screenshots and a sample of the stored events go there)
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?out dir}; mkdir -p "$out"
V=8.15.3
PW=$(head -c 24 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 20)
KEY=$(head -c 48 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 32)
tmp=$(mktemp -d)
cleanup() {
  for c in kb ls es; do docker logs "$c" > "$out/$c.log" 2>&1 || true; done
  docker rm -f kb ls es >/dev/null 2>&1 || true
  docker network rm elk >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker network create elk >/dev/null

echo "--- Elasticsearch $V"
docker run -d --name es --hostname es --net elk -p 127.0.0.1:9200:9200 -e discovery.type=single-node \
  -e ELASTIC_PASSWORD="$PW" -e ES_JAVA_OPTS="-Xms1g -Xmx1g" docker.elastic.co/elasticsearch/elasticsearch:$V >/dev/null
for _ in $(seq 90); do docker cp es:/usr/share/elasticsearch/config/certs/http_ca.crt "$tmp/ca.crt" 2>/dev/null && break; sleep 2; done
es() { curl -sS --fail-with-body --cacert "$tmp/ca.crt" -u "elastic:$PW" -H 'Content-Type: application/json' "https://localhost:9200$1" "${@:2}"; }
for _ in $(seq 90); do es / >/dev/null 2>&1 && break; sleep 2; done
chmod 644 "$tmp/ca.crt"   # (a public certificate; Logstash and Kibana run as their own users)
es / | grep -q '"number"' && echo "up, HTTPS checked against its own CA"
es /_security/user/kibana_system/_password -X POST -d "{\"password\":\"$PW\"}" >/dev/null

echo "--- Logstash with webui/elastic/logstash.conf"
docker run -d --name ls --net elk -p 127.0.0.1:5514:5514 -p 127.0.0.1:5514:5514/udp -p 127.0.0.1:12201:12201/udp \
  -v "$PWD/webui/elastic/logstash.conf:/pipelines/logstash.conf:ro" -v "$PWD/tests/elastic/gelf.conf:/pipelines/gelf.conf:ro" \
  -v "$PWD/tests/elastic/pipelines.yml:/usr/share/logstash/config/pipelines.yml:ro" -v "$tmp/ca.crt:/certs/ca.crt:ro" \
  -e ES_HOSTS=https://es:9200 -e ES_USER=elastic -e ES_PASSWORD="$PW" -e ES_CA=/certs/ca.crt -e XPACK_MONITORING_ENABLED=false \
  docker.elastic.co/logstash/logstash:$V >/dev/null

echo "--- Kibana"
docker run -d --name kb --net elk -p 127.0.0.1:5601:5601 -v "$tmp/ca.crt:/certs/ca.crt:ro" \
  -e ELASTICSEARCH_HOSTS=https://es:9200 -e ELASTICSEARCH_USERNAME=kibana_system -e ELASTICSEARCH_PASSWORD="$PW" \
  -e ELASTICSEARCH_SSL_CERTIFICATEAUTHORITIES=/certs/ca.crt -e XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY="$KEY" \
  -e TELEMETRY_OPTIN=false docker.elastic.co/kibana/kibana:$V >/dev/null

# (Docker takes connections on the port before Logstash listens: wait for Logstash itself)
for _ in $(seq 120); do
  docker logs ls 2>&1 | grep -c 'Pipelines running.*webfilter' >/dev/null && break
  [ "$(docker inspect -f '{{.State.Running}}' ls)" = true ] || { echo "FAIL Logstash stopped:"; docker logs ls 2>&1 | grep -E 'ERROR|FATAL' | tail -5; exit 1; }
  sleep 2
done
docker logs ls 2>&1 | grep -c 'Pipelines running.*webfilter' >/dev/null || { echo "FAIL Logstash did not start its pipelines"; exit 1; }
sleep 3
echo "--- the filter's events, as the box sends them"
python3 webui/tests/elastic_check.py send "$tmp"
sleep 8
es /logs-cynthology_webfilter-default/_refresh -X POST >/dev/null || true
es /gelf-check/_refresh -X POST >/dev/null || true
python3 webui/tests/elastic_check.py verify "$tmp" "$PW" "$out"

echo "--- the dashboard in Kibana"
kb() { curl -sS --fail-with-body -u "elastic:$PW" -H 'kbn-xsrf: true' "http://localhost:5601$1" "${@:2}"; }
for _ in $(seq 120); do kb /api/status 2>/dev/null | grep -q '"level":"available"' && break; sleep 3; done
r=$(kb "/api/saved_objects/_import?overwrite=true" -X POST -F file=@webui/elastic/kibana-dashboard.ndjson)
echo "$r" | python3 -c 'import json,sys; r=json.load(sys.stdin); print("imported", r.get("successCount"), "objects"); sys.exit(0 if r.get("success") and not r.get("errors") else 1)' \
  || { echo "FAIL import: $r"; exit 1; }
KB_PW="$PW" node webui/tests/elastic_shot.js "http://localhost:5601" "$out"
echo "all Elastic checks passed"
