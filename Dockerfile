ARG RUNTIME=acrapertus8e27a79552.azurecr.io/selfhost/apertus-8b@sha256:5286e9baa074289caa4b6d8995c8580a6ab184c2e0db18e2fc7f4a0ed57abace
FROM ${RUNTIME} AS service
WORKDIR /opt/foster70
ENV HF_HUB_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 PYTHONDONTWRITEBYTECODE=1
COPY checkpoint.json model.py server.py run.py ./

FROM service AS checks
COPY test_server.py test_model.py ./
RUN python3 -m unittest -v test_server test_model && python3 run.py --help && python3 -c 'import torch; from transformers import Apertus1p5ForConditionalGeneration; assert torch.__version__.startswith("2.8.0+cu126")'

FROM service
COPY --from=checks /opt/foster70/run.py ./run.py
ENTRYPOINT ["python3", "run.py"]
CMD ["--help"]
