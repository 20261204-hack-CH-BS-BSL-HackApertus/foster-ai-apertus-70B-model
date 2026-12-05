"""Load the pinned Apertus 70B text model once from a read-only snapshot."""
import hashlib
import json
import os
from pathlib import Path

MODEL = 'swiss-ai/Apertus-v1.5-70B'
REVISION = 'b212ebf8758bcd8200cc26b83a3f14759a94aa56'
MANIFEST_SHA = '99c7c09754640712d14d20e453588a87d41c56c8a83428bd0d1ace5b6de5d40b'
CONTEXT_TOKENS = 4096


class ContextLimit(ValueError):
    """The rendered conversation and reserved output exceed our service budget."""


def release():
    raw = Path(__file__).with_name('checkpoint.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != MANIFEST_SHA:
        raise ValueError('Release manifest digest mismatch')
    values = json.loads(raw)
    if (values['repository'], values['revision']) != (MODEL, REVISION):
        raise ValueError('Unexpected model release')
    return values['files']


def verify_files(snapshot, inventory):
    if snapshot.is_symlink() or not snapshot.is_dir() or set(os.listdir(snapshot)) != set(inventory):
        raise ValueError('Provide a directory containing only the pinned release files')
    for name, descriptor in inventory.items():
        path = snapshot / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size != descriptor['size']:
            raise ValueError(f'Invalid release file: {name}')
        digest = hashlib.sha256()
        with path.open('rb') as stream:
            for chunk in iter(lambda: stream.read(8 * 1024**2), b''):
                digest.update(chunk)
        if digest.hexdigest() != descriptor['sha256']:
            raise ValueError(f'Incorrect release digest: {name}')


def require_text_layers(model, loading, torch, device):
    for category in ('missing_keys', 'unexpected_keys', 'mismatched_keys'):
        for item in loading[category]:
            name = item if isinstance(item, str) else item[0]
            if name.startswith(('model.language_model.', 'lm_head.')):
                raise ValueError('Incomplete language weights')
    if loading.get('error_msgs') or loading.get('conversion_errors'):
        raise ValueError('Native model loading failed')
    language = model.model.language_model
    if model.lm_head.out_features != 131072:
        raise ValueError('Unexpected output vocabulary')
    for weight in (model.lm_head.weight, language.embed_tokens.weight):
        if weight.dtype != torch.bfloat16 or weight.device.type != device.type:
            raise ValueError('Embedding and head placement or dtype mismatch')
    if device.type == 'cpu':
        proj = language.layers[0].mlp.down_proj.weight
        if (len(language.state_dict()) + len(model.lm_head.state_dict()) != 1123
                or proj.dtype != torch.bfloat16 or proj.device.type != 'cpu'):
            raise ValueError('Unexpected language tensor inventory or CPU precision')
    else:
        import bitsandbytes as bnb
        layers = [module for module in language.modules() if isinstance(module, bnb.nn.Linear4bit)]
        if not layers or any(layer.compute_dtype != torch.bfloat16 or layer.weight.quant_state.quant_type != 'nf4'
                             for layer in layers):
            raise ValueError('Unexpected quantized language layer precision')


class NativeModel:
    def __init__(self, snapshot, profile, threads):
        from transformers import Apertus1p5ForConditionalGeneration, AutoTokenizer, BitsAndBytesConfig
        import torch

        if profile not in ('cpu-bf16', 'cuda-nf4'):
            raise ValueError('Unknown inference profile')
        options = {}
        if profile == 'cpu-bf16':
            flags = next((line.partition(':')[2].split() for line in Path('/proc/cpuinfo').read_text().splitlines()
                          if line.partition(':')[0].strip() == 'flags'), [])
            if not {'avx512_bf16', 'amx_bf16'}.intersection(flags):
                raise RuntimeError('Native BF16 instructions required for the CPU profile')
            if not 1 <= threads <= len(os.sched_getaffinity(0)):
                raise ValueError('Thread count exceeds CPU allocation')
            torch.set_num_threads(threads)
            torch.set_num_interop_threads(1)
            self.device = torch.device('cpu')
        else:
            if not torch.cuda.is_available() or not torch.cuda.is_bf16_supported(including_emulation=False):
                raise RuntimeError('The CUDA profile requires one native BF16 GPU')
            self.device = torch.device('cuda', 0)
            options['quantization_config'] = BitsAndBytesConfig(
                load_in_4bit=True, bnb_4bit_quant_type='nf4', bnb_4bit_use_double_quant=True,
                bnb_4bit_compute_dtype=torch.bfloat16,
                llm_int8_skip_modules=['lm_head', 'model.vision_tokenizer', 'model.audio_tokenizer'],
            )
        verify_files(snapshot, release())
        self.tokenizer = AutoTokenizer.from_pretrained(snapshot, local_files_only=True, trust_remote_code=False)
        native, loading = Apertus1p5ForConditionalGeneration.from_pretrained(
            snapshot, local_files_only=True, trust_remote_code=False, use_safetensors=True,
            dtype=torch.bfloat16, device_map={'': self.device}, output_loading_info=True, **options,
        )
        self.model = native.eval()
        require_text_layers(native, loading, torch, self.device)
        self.model.lm_head.register_forward_hook(self._check_scores)
        ids = native.generation_config.eos_token_id
        self.eos = {ids} if isinstance(ids, int) else set(ids)

    @staticmethod
    def _check_scores(_module, _inputs, scores):
        import torch
        if scores.shape[-1] != 131072 or not torch.isfinite(scores[:, -1]).all().item():
            raise FloatingPointError('Invalid language logits')

    def generate(self, messages, max_tokens):
        import torch
        batch = self.tokenizer.apply_chat_template(messages, add_generation_prompt=True, enable_thinking=False,
                                                   tokenize=True, return_tensors='pt', return_dict=True)
        length = batch.input_ids.shape[1]
        if length + max_tokens > CONTEXT_TOKENS:
            raise ContextLimit('Context budget exceeded')
        with torch.inference_mode():
            sequences = self.model.generate(**batch.to(self.device), max_new_tokens=max_tokens,
                                            do_sample=False, use_cache=True)
        tokens = sequences[0, length:].tolist()
        if not 0 < len(tokens) <= max_tokens:
            raise ValueError('Unexpected model continuation size')
        text = self.tokenizer.decode(tokens, skip_special_tokens=True)
        if not text.strip():
            raise ValueError('No visible completion')
        return text, 'stop' if tokens[-1] in self.eos else 'length', length, len(tokens)
