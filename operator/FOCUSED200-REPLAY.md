# Replay the 200 raw Apertus decisions offline · Reproducir las 200 decisiones de Apertus sin conexión

## English

This reproduces the decision stage for the organizer’s 200 test invoices. The registered guest can consume authenticated extraction shards as they arrive. The replay uses the complete frozen packet with the same prompt, tokenizer, native generator and BF16 weights. Each invoice receives one greedy token, `Y` (1089, `pay`) or `N` (1078, `not_pay`).

**Private handoff.** An authorized custodian must provide the final `input.json`, `binding.json` and original native `sealed.json`. Obtain their three SHA-256 values through a separately authenticated handoff. The packet contains the predicted extraction and issue-date registry checks. The original seal stays outside the inference container. The source checkout alone cannot supply the private inputs or establish a result.

**Machine.** Use an isolated Ubuntu x86-64 host with rootful Docker Engine, default UID mapping, Git with SHA-256 repository support, Python 3 and Bash. The tested machine had 384 GiB RAM, an Intel Xeon Platinum 8573C and 24 physical cores. Allow at least 24 CPUs in the container affinity and expose `avx512_bf16` or `amx_bf16`. Preload the exact image with its registry digest and the 13 regular files of `swiss-ai/Apertus-v1.5-70B` revision `b212ebf8758bcd8200cc26b83a3f14759a94aa56` (144,644,997,492 bytes) on local disk. UID 65534 must be able to read the snapshot. The model checks every file size and SHA-256 before loading.

**Run.** Set the seven environment variables listed below in a local administrator shell. Use absolute paths, a sponsor-controlled checkout, a private handoff directory, and an existing private directory for `WORK_PARENT`. Save the shared block as `replay.sh` and run `bash replay.sh`. It uses the original guest’s command builder in complete-packet mode, with a fresh journal and a new local replay UUID. The UUID satisfies the journal binding. The original Azure VM identity, source ETags and stream schedule remain in their original custody receipts.

## Español

Este procedimiento reproduce la decisión sobre las 200 facturas de prueba en el orden del organizador. El operador registrado puede procesar lotes autenticados conforme termina la extracción. La reproducción utiliza el expediente final con el mismo texto de entrada, tokenizador, generador nativo y pesos BF16. Por cada factura genera un único token mediante decodificación voraz, `Y` (1089, `pay`) o `N` (1078, `not_pay`).

**Entrega privada.** El custodio autorizado debe entregar los archivos finales `input.json`, `binding.json` y el resultado nativo original `sealed.json`. Obtenga los tres SHA-256 mediante una entrega autenticada por separado. El expediente contiene la extracción predicha y las comprobaciones de registro vigentes en la fecha de emisión. El resultado original queda fuera del contenedor. Para reproducir las decisiones hacen falta tanto los archivos privados como el código.

**Equipo.** Use un sistema aislado Ubuntu x86-64 con Docker Engine en modo root y asignación de UID predeterminada, Git compatible con repositorios SHA-256, Python 3 y Bash. El equipo probado tenía 384 GiB de RAM, un Intel Xeon Platinum 8573C y 24 núcleos físicos. El contenedor necesita una afinidad de al menos 24 CPU y las instrucciones `avx512_bf16` o `amx_bf16`. Precargue la imagen con su digest de registro y los 13 archivos de la revisión indicada (144.644.997.492 bytes), legibles por el UID 65534. El modelo comprueba el tamaño y el SHA-256 de cada archivo antes de cargarlo.

**Ejecución.** Defina las siete variables del bloque en una consola local de administración. Use rutas absolutas, una copia del repositorio bajo su control, una carpeta privada para la entrega y otra ya existente para `WORK_PARENT`. Guarde el bloque como `replay.sh` y ejecute `bash replay.sh`. Se utiliza el mismo constructor de comandos del operador, con el expediente completo, un registro de ejecución nuevo y un UUID local. La identidad original de Azure, los ETags y el orden de llegada se conservan en los justificantes de custodia originales.

## Shared command · Comando común

```bash
set -euo pipefail
python3 -I -B - "${MODEL_REPO:?}" "${SNAPSHOT_DIR:?}" "${HANDOFF_DIR:?}" "${WORK_PARENT:?}" \
  "${INPUT_SHA256:?}" "${BINDING_SHA256:?}" "${ORIGINAL_SEAL_SHA256:?}" <<'PY'
import hashlib, json, os, subprocess, sys, tempfile, uuid
from pathlib import Path

repo, snapshot, handoff, parent = (Path(p).resolve(strict=True) for p in sys.argv[1:5])
input_sha, binding_sha, seal_sha = sys.argv[5:]
revision = "87ceb96ead6e67f059b17416b0d7fc2c673abb98e49b44fd7823282fc572ec1b"

def check(ok, message):
    if not ok:
        raise SystemExit(message)

def received(name, expected):
    f = handoff / name
    check(f.is_file() and not f.is_symlink(), "Missing or linked handoff file: " + name)
    data = f.read_bytes()
    check(hashlib.sha256(data).hexdigest() == expected, "Handoff SHA-256 mismatch: " + name)
    return data

def source(name):
    return subprocess.check_output(["git", "-c", "safe.directory=" + str(repo), "-C", str(repo),
                                    "cat-file", "blob", revision + ":" + name])

check(os.geteuid() == 0 and not (parent.stat().st_mode & 0o077), "Use root and a private WORK_PARENT")
os.umask(0o077)
work = Path(tempfile.mkdtemp(prefix="focused200-", dir=parent))
print("Replay directory:", work, flush=True)
audit, out, control = (work / n for n in ("audit", "out", "control"))
for directory in (audit, out, control):
    directory.mkdir()
for name in ("focused200_guest.py", "decision_guest.py", "historical_guest.py"):
    (control / name).write_bytes(source("operator/" + name))
sys.path.insert(0, str(control))
import focused200_guest as guest
for name in guest.SOURCE_FILES.values():
    (audit / name).write_bytes(source(name))
for name, digest in (("input.json", input_sha), ("binding.json", binding_sha)):
    (audit / name).write_bytes(received(name, digest))
original = json.loads(received("sealed.json", seal_sha))
check(original["input_sha256"] == input_sha and original["binding_sha256"] == binding_sha
      and original["native_calls"] == 200, "Original seal and final handoff disagree")
for path in audit.iterdir():
    path.chmod(0o444)
audit.chmod(0o755)
os.chown(out, 65534, 65534)

image = json.loads((audit / "focused200_protocol.json").read_bytes())["image"]
env = {"PATH": os.environ["PATH"], "DOCKER_HOST": "unix:///var/run/docker.sock"}
digests = subprocess.check_output(["docker", "image", "inspect", "--format",
                                   "{{json .RepoDigests}}", image], env=env)
check(image in json.loads(digests), "Preload the exact registry image digest")
replay_id = str(uuid.uuid4())
(work / "replay-id").write_text(replay_id + "\n")
argv = guest.docker_command(image, snapshot, audit, out, replay_id, binding_sha)
subprocess.run(argv, env=env, check=True)

replay = json.loads((out / "sealed.json").read_bytes())
headers = ("input_sha256", "binding_sha256", "model", "revision", "image", "checkpoint_manifest_sha256",
           "protocol_sha256", "native_runner_sha256", "runner_sha256", "threads", "profile", "native_calls",
           "answer_token_ids", "order_sha256", "ordered_logical_inputs_sha256", "ordered_prompts_sha256")
check(all(original[k] == replay[k] for k in headers), "Replay source or model binding differs")
ids = [r["id"] for r in json.loads((audit / "input.json").read_bytes())["rows"]]
check(len(ids) == len(set(ids)) == 200 and all([r["id"] for r in x["rows"]] == ids for x in (original, replay)),
      "Expected 200 unique rows in organizer order")
fields = ("pdf_sha256", "extraction_sha256", "flags_sha256", "prompt_sha256", "input_ids_sha256",
          "prompt_tokens", "completion_tokens", "native_calls", "native_answer", "generated_token_id", "disposition")
different = {k: sum(a[k] != b[k] for a, b in zip(original["rows"], replay["rows"])) for k in fields}
print("Differences per field / Diferencias por campo:", json.dumps(different, sort_keys=True))
check(not any(different.values()), "Replay differs from original")
print("200/200 match in organizer order / 200 de 200 coinciden en el orden del organizador")
PY
```

The native entrypoint is `python3 /audit/focused200_batch.py --snapshot /model --protocol /audit/decision_protocol.json --threads 24 --output /out/sealed.json --journal /out/journal --input /audit/input.json --binding /audit/binding.json --binding-sha256 <BINDING_SHA256>`. The guest disables networking and pulls, mounts `/model` and `/audit` read-only, sets `PYTHONPATH=/opt/foster70` and maps the replay UUID to `FOSTER_AZURE_VM_ID`. The image registry digest is `sha256:d07ab85c743e650c7658db48ff3861a498e1f72ebab998b6edb72e5c9979676f`. The checkpoint manifest hashes to `99c7c09754640712d14d20e453588a87d41c56c8a83428bd0d1ace5b6de5d40b` and the decision protocol to `f539be8b581ed62c4ce65a7fb31b98c19244f56aed96cf01c0d82653be0d7d37`.

La orden anterior ejecuta el modelo sin red ni descargas. La comparación comprueba la identidad de PDF, extracción y registro, las huellas del texto y de los tokens de entrada, el token generado y la decisión para cada factura. Se comprueba la integridad del sello original con su SHA-256 de custodia. Cada reproducción registra sus propios tiempos e identidad, que afectan al SHA-256 del sello nuevo.

Each replay has its own journal UUID and timing. Those values affect the new seal’s byte digest. The program authenticates the original seal separately and reports differences in comparable fields without printing invoice identifiers.
