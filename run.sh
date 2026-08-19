#!/bin/zsh
# HydraGuard live demo launcher.
# Starts a local HydraDB graph-node (built from source into ~/.local), ingests
# the synthetic HR/IT dataset, and serves the dashboard on http://127.0.0.1:8000.
#
# Prereqs (one-time, already done in this env):
#   - native libs built into ~/.local: pkg-config, autoconf, automake, libtool,
#     libcypher-parser, SuiteSparse GraphBLAS v9.4.2  (see /tmp/buildall.sh)
#   - HydraDB binary at ../hydradb/target/debug/graph-node  (cargo build --features server-runtime)
#   - python deps: pip install requests fastapi uvicorn
set -e

export DYLD_LIBRARY_PATH=$HOME/.local/lib
HYDRADB=/Users/cube/Documents/project/hydradb
GUARD=/Users/cube/Documents/project/hydraguard

# ---- 1) HydraDB node ----
cd "$HYDRADB"
rm -rf .hydradb
mkdir -p .hydradb/store .hydradb/cache
printf '%s\n' 'local-development-token-32-bytes' > .hydradb/auth-token
export CLOUD_PROVIDER=local LOCAL_PATH="$PWD/.hydradb/store"
export GRAPH_NAMESPACE=default GRAPH_ID=default
export GRAPH_CELL_ID=cell-0 GRAPH_CELLS=cell-0 GRAPH_NODE_ID=node-0
export GRAPH_BOLT_NODE_ADDRESSES=node-0=127.0.0.1:7687 GRAPH_ADVERTISED_BOLT_ADDR=127.0.0.1:7687
export GRAPH_DATA_CACHE_DIR="$PWD/.hydradb/cache" GRAPH_AUTH_TOKEN_FILE="$PWD/.hydradb/auth-token"
export GRAPH_ALLOW_PLAINTEXT=true RUST_MIN_STACK=33554432 RUST_LOG=info
nohup ./target/debug/graph-node > /tmp/hydra_node.log 2>&1 &
echo $! > /tmp/hydra_node.pid
echo "starting HydraDB node (pid $(cat /tmp/hydra_node.pid))..."
for i in $(seq 1 40); do
  curl -fsS http://127.0.0.1:9090/readyz >/dev/null 2>&1 && { echo "node ready"; break; }
  sleep 1
done

# ---- 2) Ingest dataset ----
cd "$GUARD"
python3 ingest.py

# ---- 3) Dashboard backend ----
nohup python3 backend.py > /tmp/backend.log 2>&1 &
echo $! > /tmp/backend.pid
sleep 2
echo "HydraGuard live at http://127.0.0.1:8000  (backend pid $(cat /tmp/backend.pid))"
