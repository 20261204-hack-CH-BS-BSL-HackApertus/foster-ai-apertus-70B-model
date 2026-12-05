# Foster Apertus 70B

Run private text inference with `swiss-ai/Apertus-v1.5-70B` revision `b212ebf8758bcd8200cc26b83a3f14759a94aa56`. The operator supplies a read-only directory containing exactly the 13 files in [checkpoint.json](checkpoint.json). Use regular files with the listed names and byte lengths. The runtime verifies every SHA-256 digest on each startup. The model files occupy 144,644,997,492 bytes.

## Build and start

Build `Dockerfile` in an authorized Linux x86-64 cloud sandbox with read access to the pinned base image. The build runs the transport, snapshot integrity and runtime import checks. The unquantized CPU profile needs native BF16 support and sufficient RAM. The tested batch machine had 384 GiB RAM, an Intel Xeon Platinum 8573C and 24 execution threads.

For Docker Compose, copy `.env.example` to `.env` and set `FOSTER_SNAPSHOT_SOURCE` to the absolute snapshot directory on the Linux host. Set the thread count and resource limits to fit that host. Start the loopback service with `docker compose up --build -d`. Run `docker compose ps` to check readiness and `docker compose down` to stop and remove it. You can also build and start it directly with Docker.

```sh
docker build --tag foster70 .
docker run --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev \
  --mount type=bind,source="$CHECKPOINT_DIR",target=/checkpoint,readonly \
  foster70 verify --snapshot /checkpoint
docker run --name foster70-live --network none --read-only --tmpfs /tmp:rw,nosuid,nodev \
  --mount type=bind,source="$CHECKPOINT_DIR",target=/checkpoint,readonly \
  foster70 serve --snapshot /checkpoint --profile cpu-bf16 --threads 24 --port 8710
```

Health becomes available after the model loads. The service binds IPv4 loopback. Run a client inside the container or in its private network namespace. With the process running, this command prints the pinned model identity and readiness state.

```sh
docker exec foster70-live python3 -c 'from urllib.request import urlopen; print(urlopen("http://127.0.0.1:8710/health").read().decode())'
```

`POST /v1/chat/completions` accepts `model`, `messages`, and an optional `max_tokens` or `max_completion_tokens` between 1 and 1024. Supply a final user message. The service supports one active greedy text generation and a 4096-token budget for the rendered messages and reserved response combined. `GET /v1/models` lists the loaded release. Restart the container to reverify and reload the snapshot. Operators with a suitable native BF16 CUDA device can request the explicitly quantized `--profile cuda-nf4` profile and give the container one GPU.

For a one-off request, pipe JSON to the `generate` subcommand. This loads the same verified model and returns visible text, a finish reason and token counts.

```sh
printf '%s\n' '{"model":"swiss-ai/Apertus-v1.5-70B","messages":[{"role":"user","content":"What is two plus three?"}],"max_tokens":24}' |
  docker run --rm -i --network none --read-only --tmpfs /tmp:rw,nosuid,nodev \
  --mount type=bind,source="$CHECKPOINT_DIR",target=/checkpoint,readonly \
  foster70 generate --snapshot /checkpoint --profile cpu-bf16 --threads 24
```

## Apple Container

The audited `container` CLI is version 1.0.0, has no registered runtime, and provides no Compose command. Install a patched `container` release at version 1.2.0 or later before using it for image inspection or checkpoint verification because version 1.0.0 has environment-inheritance and TCP-forwarder advisories. The `cpu-bf16` profile requires native x86-64 BF16 support, while `cuda-nf4` requires a native CUDA device. Apple hardware cannot execute either inference profile.

Use the Linux target explicitly and allow the CLI to select Rosetta automatically. Omit `--rosetta`. The command below verifies the mounted snapshot without starting inference.

```sh
container build --platform linux/amd64 --tag foster70 .
container run --rm --platform linux/amd64 --network none --read-only \
  --mount type=bind,source="$CHECKPOINT_DIR",target=/checkpoint,readonly \
  foster70 verify --snapshot /checkpoint
```

The service uses an isolated network namespace and binds its HTTP server to the container loopback address. Its current deployment profile has no host TCP listener. The form `--publish 127.0.0.1:H:C` applies to adapters with a listener on the container interface and cannot expose this service unchanged.

## Private Azure operator

Provision the event’s isolated `size70/cpu-vm` Terraform module with a near-term UTC shutdown. From a checkout containing both repositories, use Bash, Azure CLI, Python 3, jq and an authenticated event account. Set `MODEL_REPO` to this repository, `CPU_MODULE` to the reviewed IaC module, `SCRATCH` to an existing private directory under the checkout’s `tmp/`, and `ACCOUNT` to the event storage account with the pinned private checkpoint in its `exchange` container.

```sh
group=rg-20261204-hack-CH-BS-BSL-HackApertus
vm=vm-apertus-70b-cpu
control() { bash "$MODEL_REPO/operator/control.sh" "$1" "$group" "$vm" "$ACCOUNT" "$CPU_MODULE" "$SCRATCH"; }
control start
control status
```

Wait for `FOSTER_HTTP_RECEIPT_READY`. `control receipt` prints the built-in synthetic request and measurement. To make your own request, pipe a JSON request into the authenticated relay. It prints the response to stdout and a recovery UUID to stderr. If the exchange is interrupted, use `recover` with that UUID. Use `cleanup` with the UUID to discard an unfinished exchange.

```sh
bash "$MODEL_REPO/operator/request.sh" send "$group" "$vm" "$ACCOUNT" "$SCRATCH" < request.json
control stop
```

After stopping the service, review and apply the destroy plan for the same isolated Terraform state. The guest service has a 40-minute runtime cap. The Azure VM shutdown time and removal of its disk and network resources are managed by Terraform.
